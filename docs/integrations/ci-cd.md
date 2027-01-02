# CI/CD & Dual-Mode `parcelot` CLI Integration

Parcelot ships as a single static CLI binary (`cmd/parcelot`) that operates cleanly
in two modes:

1. **Standalone Serverless CI Mode** - runs in GitHub Actions, GitLab CI, or
   local workstations (plus any other CI via the `PARCELOT_CI_*` contract
   below) with **zero database or control-plane infrastructure**. One
   single-pass directory scan parses every supported
   manifest/lockfile (`internal/deps`, `parcelot-dependency-parser/5`), queries
   OSV `/v1/querybatch` (or runs fully offline via `--offline`), detects
   leaked secrets (always `[redacted]`), checks Dockerfile / GitHub
   Actions / Kubernetes misconfigurations, filters via OpenVEX & baseline
   diffs, and emits JSON, SARIF 2.1.0, CycloneDX/SPDX SBOMs, and Markdown
   step summaries.
2. **Connected Control-Plane Mode** - authenticates once via browser device
   authorization (`parcelot connect`) or a CI token (`PARCELOT_TOKEN`) and streams
   normalized evidence + redacted observations to
   `POST /api/v1/ci/ingest`, where Parcelot persists immutable artifacts,
   correlates KEV/EPSS/OSV-mirror intelligence, evaluates active OpenVEX
   assessments, and enforces the server gate.

For Go call evidence, supply a captured `--govulncheck` stream. For observed
module loads or affected function calls, supply `--runtime-evidence`. The
[reachability guide](../architecture/reachability.md) covers the input schema,
privacy boundaries and expiry.

## Parser matrix (`parcelot-dependency-parser/5`)

`internal/deps/deps.go` (`Parse`) is the single source of truth; parsers are
pure file-format readers - no package-manager code executes and nothing
resolves against a network.

| Ecosystem | Files |
| --- | --- |
| npm | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` (v6/v9/v12, multi-document), `yarn.lock` (Classic & Berry), `bun.lock` |
| Go | `go.mod` (`replace` directives applied), `go.sum`; `parcelot ci` also reports `pkg:golang/stdlib` at the build toolchain version |
| Python | `requirements*.txt`, `requirements.in`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock` |
| Cargo | `Cargo.toml` (incl. workspaces), `Cargo.lock` |
| Ruby | `Gemfile`, `Gemfile.lock` |
| PHP | `composer.json`, `composer.lock` |
| Maven/Gradle | `pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml`, `gradle.lockfile` |
| NuGet | `packages.lock.json`, `packages.config`, `Directory.Packages.props`, `*.csproj`, `*.fsproj`, `*.vbproj`, `*.nuspec` |
| Dart/Pub | `pubspec.yaml`, `pubspec.lock` |
| Swift PM | `Package.resolved` |
| Elixir / Hex | `mix.lock` |
| Conan | [conan.lock](../../internal/deps/ecosystems_wave1_test.go) |
| Julia | [Manifest.toml](../../internal/deps/ecosystems_wave1_test.go) |
| R / CRAN | `renv.lock` |
| Haskell | `cabal.project.freeze`, `cabal.config`, [stack.yaml.lock](../../internal/deps/ecosystems_wave1_test.go) |
| Helm | `Chart.lock` |
| CocoaPods and Carthage | `Podfile.lock`, `Cartfile.resolved` |
| Terraform | `.terraform.lock.hcl` |
| GitHub Actions | workflow files under `.github/workflows/` (`IsGitHubActionsFile`) |
| Docker | `Dockerfile*` (`IsDockerfileFile`), Compose files (`IsDockerComposeFile`) image references |

The binary Bun format (`bun.lockb`) is recognized but unsupported. Full and
incremental scans record it in `coverage.skipped` and fail the gate unless
`allow_incomplete: true` is set. See [parser coverage](../development/parser-coverage.md)
for inventory-only ecosystems, corpus cases and known gaps.

Lockfile scope/exposure for `yarn.lock`/`Cargo.lock` (and
pnpm/bun graphs) is derived from graph reachability from the declaring
manifests (`internal/deps/lockscope.go`).

## Developer Authentication (`parcelot connect`)

```sh
parcelot connect --url https://parcelot.example.invalid
```

`parcelot connect` initiates an OAuth2-style device flow
(`POST /api/v1/auth/device`), displays a one-time verification code and
approval URL (`/cli-auth?code=...`), waits for an interactive browser
session to approve scopes at `/api/v1/auth/device/approve` (rejecting
non-interactive API tokens), performs single-use AES-GCM token pickup at
`/api/v1/auth/device/poll`, verifies `/api/v1/auth/me`, and saves the named
profile under `~/.config/parcelot/config.json` (mode `0600`). For automated
environments use `PARCELOT_URL`/`PARCELOT_TOKEN` environment variables or a saved profile; token values are never passed as CLI arguments.

## Standalone CI Scan

```sh
parcelot ci scan . \
  --fail-on high \
  --sarif parcelot.sarif \
  --sbom parcelot.cdx.json \
  --vex parcelot.vex.json \
  --baseline previous.sarif \
  --only-new
```

Useful flags: `--offline`, `--osv-url`, `--json`, `--markdown`,
`--sbom-format cyclonedx|spdx`, `--no-vulns`, `--no-secrets`,
`--no-misconfig`, `--quiet`, `--step-summary=false`. The path argument may
appear before or after flags. When `$GITHUB_STEP_SUMMARY` (GitHub Actions) or
`$PARCELOT_CI_STEP_SUMMARY` is set, the Markdown summary is appended
automatically unless `--step-summary=false`.

Exit codes:

- `0`: scan succeeded and policy gate passed (or no `--fail-on` configured)
- `2`: scan succeeded but findings/observations met or exceeded `--fail-on`
- `1`: invalid configuration, missing target, upload auth error, or runtime
  failure

Go modules: `replace` directives in each `go.mod` are applied, so findings
name the module actually built; local-directory replacements are reported as
warnings. The Go standard library is reported at `go env GOVERSION` in the
module directory, never below the module's `go`/`toolchain` minimum; without
a Go toolchain on `PATH` the scan warns instead of guessing. `--offline`
sets `GOTOOLCHAIN=local`.

### Incremental monorepo rescans

Save a full report and reuse unchanged workspaces on the next scan:

```sh
parcelot ci scan . --json prior.json --offline
parcelot ci scan . --incremental prior.json --json next.json --offline
```

Reports record a SHA-256 `file_digests` map and `file_warnings`. With
`--incremental prior.json`, a dependency file whose content digest matches the
prior report is not parsed again: its prior packages and parser warnings are
reused for the same source path. Changed, new, deleted and previously failed
files are rescanned; Maven POMs are reused only when the complete POM set is
unchanged because resolution crosses modules. All post-walk processing, graph
scopes, authoritative file filtering, OSV queries, VEX/baseline filtering and
the gate rerun over the merged set, so incremental reports match a full scan.
Secret and misconfiguration rules still inspect every eligible file.

The additive `incremental` block reports `reused_files`, `rescanned_files`,
`reused_workspaces` and `rescanned_workspaces`; a workspace counts as rescanned
if any of its dependency files changed. An unusable prior report (wrong schema,
no digests, or combined with `--only-new`) falls back to a full scan and names
the reason. `scripts/verify-parser-corpus` proves unchanged and changed-workspace
incremental rescans equal full scans across the pinned real-world corpus.

## Connected CI Scan (`--upload`)

```sh
PARCELOT_URL=https://parcelot.example.invalid \
PARCELOT_TOKEN=parcelot_... \
parcelot ci scan . --upload --fail-on high --sarif parcelot.sarif --sbom parcelot.cdx.json
```

1. Normalized packages, OSV findings, and strictly `[redacted]` secret/
   misconfig observations are submitted to `POST /api/v1/ci/ingest`.
2. Parcelot resolves the repository (or creates an org project for admin/owner
   tokens), stores immutable normalized evidence artifacts, persists scan
   runs, rebuilds intelligence matches (including the local OSV mirror),
   evaluates OpenVEX assessments, and returns `project_url` + gate result.
3. Unredacted observation values are rejected fail-closed (HTTP `400`).
4. `commit_sha` must be the 40-hex git commit of the scanned checkout;
   any other value is rejected (HTTP `400`).
5. The upload becomes the project's latest posture only when its branch is
   the project's default branch and it is not a pull-request run
   ([`migrations/0042_scan_evidence_branch.sql`](../../migrations/0042_scan_evidence_branch.sql)).

## Configuration File (`.parcelot.yml`)

Place `.parcelot.yml` at the repository root (CLI flags override file values):

```yaml
fail_on: high
scan_types:
  - dependency-vulnerabilities
  - secret-detection
  - misconfiguration-detection
ignore_paths:
  - "**/*_test.go"
  - "**/testdata/**"
ignore_rules:
  - PARCELOT-GHA-002
ignore_vulns:
  - GHSA-example-1234
vex: parcelot.vex.json
baseline: baseline.sarif
offline: false
block_install_scripts: false
```

`block_install_scripts: true` (or the CLI flag `--block-install-scripts`)
turns suspicious lifecycle/install hooks (`preinstall`/`postinstall`, Python
`setup.py` command hooks, and similar obfuscated network/shell install-script
patterns) into blocking `PARCELOT-INSTALL-001` findings in JSON, SARIF, and
gate evaluation. Set `PARCELOT_OFFLINE_MODE=true` (or pass `--offline`) to
prevent public HTTP(S) egress during CI scans and uploads.

## GitHub Actions

Install-time prevention with the shield composite action and adoption templates
are in [adoption-kit.md](adoption-kit.md).

```yaml
- uses: Dvorinka/parcelot@main
  with:
    fail-on: "high"
    sarif: "parcelot.sarif"
    sbom: "parcelot.cdx.json"
    upload: "true"
    url: ${{ vars.PARCELOT_URL }}
    token: ${{ secrets.PARCELOT_TOKEN }}
```

## GitLab CI

```yaml
parcelot_scan:
  image:
    name: parcelot-ci:latest
    entrypoint: [""]
  script:
    - parcelot ci scan . --fail-on high --json parcelot-report.json --sbom parcelot.cdx.json
  artifacts:
    when: always
    paths:
      - parcelot-report.json
      - parcelot.cdx.json
```

## Other CI providers (`PARCELOT_CI_*`)

GitHub Actions and GitLab CI metadata are detected automatically. Other CI
systems can supply Parcelot-owned metadata via `PARCELOT_CI_*` environment
variables, or via the `--provider`, `--repo`, `--branch` and `--commit` flags
(flags win for those fields over environment values). These variables also
override matching fields when GitHub Actions or GitLab CI was auto-detected.

| Variable | Meaning |
| --- | --- |
| `PARCELOT_CI_SOURCE` | Value for upload `ci_source`; defaults to `parcelot-ci` when other `PARCELOT_CI_*` metadata is set |
| `PARCELOT_CI_REPOSITORY` | Repository full name (`owner/repo`) |
| `PARCELOT_CI_BRANCH` | Branch name |
| `PARCELOT_CI_COMMIT_SHA` | 40-hex commit SHA |
| `PARCELOT_CI_RUN_ID` | Run identifier; sets idempotency key `parcelot-ci-<run-id>` |
| `PARCELOT_CI_RUN_URL` | URL for the CI run |
| `PARCELOT_CI_PR_NUMBER` | Pull or merge request number |
| `PARCELOT_CI_STEP_SUMMARY` | File path for the appended Markdown summary |

```sh
PARCELOT_CI_SOURCE=buildkite \
PARCELOT_CI_REPOSITORY=acme/widgets \
PARCELOT_CI_BRANCH=main \
PARCELOT_CI_COMMIT_SHA="$BUILDKITE_COMMIT" \
PARCELOT_CI_RUN_ID="$BUILDKITE_BUILD_ID" \
PARCELOT_CI_RUN_URL="$BUILDKITE_BUILD_URL" \
PARCELOT_CI_STEP_SUMMARY=parcelot-summary.md \
parcelot ci scan . --upload --fail-on high --sarif parcelot.sarif
```

See [docs/operations/performance.md](../operations/performance.md)
for offline/OSV-mirror tuning of CI scans.


## Reachability (`parcelot ci scan`)

CI findings carry `reachability` (`reachable`/`imported`/`unreachable`/
`unknown`, migration `0049`) alongside exposure, computed locally in
`internal/ciscan/reachability.go`:

- **Go**: `govulncheck -json` call-graph evidence (`reachable` when the
  vulnerable symbol is called, `unreachable` when the call graph proves it is
  not); Go AST import/call scanning is the fallback when no govulncheck data
  is supplied.
- **JS/TS & Python**: static AST/import analysis — a package whose module is
  imported by scanned source is `imported`, otherwise `unknown` (never
  fabricated as unreachable from absence alone).

Reachability is filterable on the API and MCP (`?reachability=` on
`/findings` and `/findings/advisories`; see
[mcp.md](mcp.md)) and never changes severity — it prioritizes review.
Server-side Quick OSV Scan on a CI-uploaded project has no source tree to
re-analyze; it carries forward the prior scan's reachability only when the
package URL, source path, and advisory ID or alias all match, and leaves other
findings `unknown` rather than guessing.

## PR gate publishing (`publish-gate`)

With a connected server, publish the Org Policy verdict for a commit as a
native gate:

```sh
# API (write scope + maintain permission on the project)
POST /api/v1/projects/:id/policy/publish-gate
```

GitHub receives a native Check Run; GitLab/Gitea/Forgejo receive the
equivalent commit status + comment (`CheckRunWriter` mapping). Under
confidential disclosure (`effectiveDisclosure`, the default for public
repositories) the gate text omits advisory IDs, severities, and KEV/EPSS
detail. See [notifications.md](notifications.md).

## Signed air-gap bundles (`parcelot airgap`)

```sh
parcelot airgap keygen --out-dir <dir> [--force]
parcelot airgap export --source <dir> --out <bundle.tar.gz> --private-key <key.pem>
parcelot airgap verify --bundle <bundle.tar.gz> --public-key <key.pem>
parcelot airgap import --bundle <bundle.tar.gz> --public-key <key.pem> --dest <dir>
```

`keygen` creates an Ed25519 key pair (`airgap-private.pem` /
`airgap-public.pem`, mode `0600`); `export` packs a source directory into a
`.tar.gz` bundle with a canonical `manifest.json` and an Ed25519 signature
over it (`internal/airgap`); `verify` checks signature and digests without
extracting; `import` verifies first, then extracts. Tampered bundles and
wrong public keys are refused.

### Control-plane air-gap mirror API

Authenticated admin/write routes move OSV mirror records into a disconnected
control plane without direct database access:

- `POST /api/v1/airgap/export` with JSON
  `{"private_key_pem":"...","ecosystems":["npm"]}`
  (`ecosystems` optional; defaults to configured/stored mirror ecosystems)
  returns an `application/gzip`
  Ed25519-signed bundle attachment plus `X-Parcelot-Airgap-Key-Id` and
  `X-Parcelot-Airgap-Files` headers. The bundle carries `osv_mirror/` records
  and, when synced, `malicious_feed/sources.json` plus
  `malicious_feed/<source_key>.jsonl` snapshots with license, normalization
  version, upstream revision and digest metadata. Large mirrors export only
  exact `MAL-*` entries as a verified subset. The private key is used only to
  sign and is never returned or logged.
- `POST /api/v1/airgap/import` accepts `multipart/form-data` with `bundle`
  (the `.tar.gz`) and `public_key_pem`; it verifies the manifest signature and
  every payload digest before upserting OSV records and malicious-feed
  snapshots, rebuilding matches and finding provenance. It returns
  per-ecosystem record counts and per-source `malicious_feeds` results
  (`key`, `items`, `subset`, `license`, `normalization_version`,
  `upstream_revision`, `raw_sha256`). Bundles are capped at 64 MiB.

For local mirror bootstrap without an API bundle, `POST
/api/v1/intelligence/osv-mirror/bootstrap` accepts optional `ecosystems` and
returns HTTP 202 `{status, ecosystems, offline_mode}`; it rejects concurrent
runs and, under `PARCELOT_OFFLINE_MODE=true`, only permits a `file://` mirror
source (`PARCELOT_OSV_MIRROR_URL`).
