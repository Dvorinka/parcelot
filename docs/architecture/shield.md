# `parcelot shield` install-time gate

Date: 2026-12-31. Status: implemented and tested (P22-05).

`parcelot shield` intercepts package-manager installs before package code or
lifecycle scripts run. It combines a CLI wrapper (`parcelot shield <manager>
...`) and a local proxy mode (PATH shim generation) with local policy/feed
checks, control-plane package risk signals, an Ed25519-signed offline decision
cache, explicit fail-open/fail-closed behavior, terminal explanations with an
override path, and local + control-plane audit events.

## Commands

```sh
# wrapper: evaluates install targets, then delegates to the real manager
parcelot shield npm install evil-package@1.0.0
parcelot shield --policy .parcelot-shield.json --offline pip install pkg==1.2.3

# local proxy mode: PATH shims for npm/pnpm/yarn/bun, pip/pip3/uv/poetry,
# cargo, go, gem, composer, dotnet, pub, dart
parcelot shield proxy --dir ~/.local/share/parcelot/shims
export PATH="$HOME/.local/share/parcelot/shims:$PATH"

# inspect recorded decisions (same shield.decision audit rows in the API)
parcelot shield events --limit 50
parcelot shield events --decision block --subject pkg:npm/evil@1.0.0 --json
```

Wrapper flags must come before the manager: `--offline`, `--fail-open`,
`--fail-closed` (default), `--policy FILE`, `--feed FILE`, `--cache FILE`,
`--cache-key FILE`, `--audit-file FILE`, `--allow PURLS`, `--dry-run`,
`--quiet`. A blocked install exits with code 6 before the manager runs and
prints the block reason, signals, source, and the exact override path
(`allow` list or `--allow <purl>`; overrides are audited).

### Supported managers

- npm ecosystem: `npm`, `pnpm`, `yarn`, `bun`
- PyPI: `pip`/`pip3`, `uv` (`uv add` and `uv pip install`), `poetry add`
- Cargo: `cargo install`, `cargo add`
- Go: `go get`, `go install` (`module@version`)
- RubyGems: `gem install` (`-v/--version`)
- Composer: `composer require` (`vendor/pkg:version`)
- NuGet: `dotnet add ... package Name --version V`
- Pub: `pub add` / `dart pub add`

Non-install commands and local paths/URLs are delegated unchanged. Unpinned
requirements keep the package name without inventing a version; the PURL omits
the version for cache/policy identity in that case.

## Decision order and policy

Local policy is JSON (`parcelot.shield.policy.v1`) loaded over defaults from
`.parcelot-shield.json` in the working directory, `PARCELOT_SHIELD_POLICY`, or
`$XDG_CONFIG_HOME/parcelot/shield/policy.json`:

1. Explicit `block` list match -> block (`source=policy`).
2. Explicit `allow` list or one-off `--allow` match -> allow with
   `override=true` (audited).
3. Local malicious-package feed match (`parcelot.shield.feeds.v1` file) ->
   block with signal `pkg.malware.feed`, feed source, id, license and summary
   (`source=local-feed`).
4. Valid signed cache entry (not expired) -> cached decision (`source=cache`);
   explicit local `warn` list can upgrade an allow to warn.
5. Offline with no valid cache entry -> `--fail-open` allows with warning
   (`source=fail-mode`); default fail-closed blocks.
6. Online lookup `GET /api/v1/packages/risk?subject_key=<purl>`:
   - `block_signals` (default `pkg.malware.feed`,
     `pkg.dependency-confusion.indicator`), or a critical severity signal ->
     block;
   - `warn_signals` (advisory match, install script, age/version burst,
     maintainer change, typosquat, missing provenance, obfuscated/binary
     payload, license policy), or high/medium severity -> warn;
   - otherwise allow.
   API/network failure without a valid cache follows the same fail-mode rule.

Policy defaults: `fail_open=false` (fail-closed), `cache_ttl_seconds=86400`.
The registry signal ids match `GET /api/v1/risk-signals/registry` (P22-01).

## Signed offline decision cache

The cache is JSON at `$XDG_CONFIG_HOME/parcelot/shield/decision-cache.json`
(override `--cache`), with an Ed25519 key at `decision-cache-key.pem`
(mode 0600, generated on first use). The payload (base64) contains per-PURL
`decision`, `reason`, `signals`, `source`, `observed_at`, `expires_at`; the
`signature` covers the exact payload bytes. Invalid/tampered signatures are
never trusted: online runs replace the cache after a successful API decision,
and offline runs fall through to fail-open/fail-closed. Offline runs never
contact the control plane and record decisions in the local audit JSONL.

## Audit

Every decision writes a local JSONL event (`parcelot.shield.audit.v1`) to
`$XDG_CONFIG_HOME/parcelot/shield/audit.jsonl` (override `--audit-file`).
Online runs with a configured token also POST the event to
`POST /api/v1/shield/events` (write scope), which records a
`shield.decision` row in `audit_events` with manager, ecosystem, package,
version, PURL, decision, reason, signals, source, offline, fail-open, override,
policy path and client version. `GET /api/v1/shield/events` lists those rows
with `q`/`subject`/`decision` filters, pagination and org-wide decision summary
counts. The web console exposes the same data at `/shield`, with links to the
package risk page for each row. Offline audit remains local and is never
uploaded until an operator chooses to inspect/forward it.

## Performance

Budget from the competitive plan: decision p95 <= 50 ms with a warm local
cache. Measured on `tdub` (`go test -v ./cmd/parcelot -run
TestShieldWarmDecisionLatencyBudget`, 200 iterations, new gate + signed cache
file load/verify + decision per iteration):

- file-warm decision: p50 96.04 us, p95 125.616 us (budget 50 ms)
- in-process warm cache (`go test -v ./internal/shield -run
  TestWarmCacheDecisionLatencyBudget`, 500 iterations): p50 280 ns, p95 341 ns

Both are published in [performance.md](../operations/performance.md).

## Limits

- v1 wraps install commands by parsing arguments and delegates to the real
  package manager; it does not proxy registry HTTP traffic or intercept
  transitive dependency resolution itself.
- The online signal lookup reads stored org package risk signals; the local
  feed format is the offline malicious-package source until P22-06/P22-07
  extend org policy, exceptions and risk UI.
- Overrides are single-control local allow entries in P22-05; dual-control
  scoped exceptions with expiry/approver are P22-06.
