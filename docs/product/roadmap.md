# Parcelot roadmap

Status: build `2.4.0`, schema `0001`..`0081`, 7 binaries, 27 task-shaped MCP tools (20 read-only + 7 opt-in write, 54 legacy aliases).
Machine-readable execution history lives in
[execution-state.json](../development/execution-state.json). Release notes live
in [CHANGELOG.md](../../CHANGELOG.md).

## Shipped in v2.0.x

All planned platform, trust, UI, remediation, enterprise, and identity phases
are complete and verified on `main`:

- **Trust and evidence:** Playwright browser suite + axe accessibility checks
  in CI; structured incomplete-scan gating for unreadable lockfiles; 22-case
  commit-pinned real-world parser corpus with weekly CI; CI-scan fallback in
  `/dependencies`; clear off-default-branch posture notices; nightly and tag
  `runtime-verify` workflow with zero skipped sandbox probes.
- **Distribution and setup:** Multi-arch (`amd64`/`arm64`) GHCR images for
  API and all three workers; signed Linux/macOS binary releases with
  `SHA256SUMS`, `install.sh`, and keyless Sigstore bundles; guided first-run
  setup; `scripts/check-version` parity enforcement across binaries, web,
  Docker, Helm, Compose, README, and Node.
- **Parcel console redesign:** Unified parcel design system across Board,
  Projects, Project detail, Vulnerabilities (with One at a time triage),
  Dependencies (grouped version sprawl), Scan detail (four-step story),
  Intelligence, Updates, Agents, Settings, Integrations, Notifications, and
  Jobs, plus single consolidated stylesheet and Ink/Paper themes at 1440px and
  390px.
- **Remediation and multi-forge writes:** MIT `lockfile-regen` covering npm,
  pnpm, Yarn, Bun, Go, Cargo, uv, Poetry, PDM, Pipenv, Bundler, Composer,
  NuGet, and Pub (draft PRs, scripts disabled, fixture git/forge proof);
  Bitbucket Cloud/DC and Azure DevOps writes; UI controls for policy gate
  publishing, worker disable, posture snapshots, and scan schedules.
- **Context and performance:** `CODEOWNERS` ownership and owner-based
  notification routing; Docker Compose and Kubernetes deployment discovery with
  production-first queue sorting and filtering; incremental monorepo rescans
  (`--incremental`); factual upgrade confidence (semver distance, cached
  registry release age across 9 registries, cross-repo PR outcomes).
- **Enterprise and identity:** OIDC PKCE SSO, SAML 2.0 SP, SCIM 2.0
  provisioning, HA leader-fenced SIEM streaming (`PARCELOT_SIEM_FLUSH_INTERVAL`),
  Ed25519-signed air-gap bundles, compliance profiles, and complete Parcelot
  identity across repository paths, binaries, env vars, tokens, headers,
  containers, Helm, systemd, docs, and migration `0060`.
- **Public site and docs:** Interactive `/welcome` landing page with live
  seeded screenshot gallery and offline-searchable `/docs` reader with inline
  showcase figures.
- **Autonomy, performance, and console polish:** Migration `0061` (8 composite
  and partial indexes), lock-free session/token auth, single-query
  `Store.Counts`, 5m posture-trend cache, parallel CTEs and
  `GET /api/v1/board/bootstrap` (overview 317.26 ms / 8 requests -> 53.55 ms /
  1 request, `-83.1%`), parallel CLI scanner (`juice-shop --offline` 23.39 s ->
  0.83 s, `-96.4%`), lazy-chunked `/docs` (`286.16 KB` -> `22.17 KB`, `-92.3%`),
  WOFF2-only IBM Plex Mono (0 B legacy `.woff`), tightened CSP, dead
  `boneyard-js` removed, live Autonomy & External Dependency Map
  (`GET /api/v1/system/autonomy`, Settings tab, `parcelot autonomy`, MCP
  `parcelot_get_autonomy_status`, `docs/architecture/external-dependencies.md`),
  Board Shared-risk lens / Spotlight `/` / after-plan simulator, Command Palette
  live package & CVE search + recent jumps + quick actions, Dependencies version
  consolidation parcel, Triage Deck progress bar + `Z` undo skip, and fixed a
  pre-existing unclosed CSS comment that had hidden 227 lines of styles
  (`.facet-chip`, `.spectrum-*`, `.projects-toolbar`) plus inverted triage
  `<Severity>` contrast.
- **Phase 17 sovereignty, depth, and craft:** Migration `0062` (per-user org-scoped
  Board plans) and `0063` (live cluster workloads), plus `0064` (namespace in
  the workload identity key); `PARCELOT_OFFLINE_MODE`
  hard egress guard across all 7 binaries and HTTP clients; one-shot OSV mirror
  bootstrap plus admin Ed25519-signed air-gap export/import APIs (verify before
  upsert); private registry/EOL mirror overrides and install-script behavioral
  gates (`block_install_scripts` / `--block-install-scripts`); server-persisted
  Board plan CRUD and portfolio consolidation sweeps queuing real
  `lockfile-regen` update requests; `POST /api/v1/deployments/cluster-sync` with
  runtime-live KEV correlation; ETag / `304 Not Modified` conditional reads,
  single-pass dependency/intelligence package queries, streamed CSV/SBOM/SARIF
  exports, modular CSS (`apps/web/src/styles/`), interactive SVG autonomy
  boundary diagram with offline/airgap controls, posture time-travel slider,
  keyboard shortcut sheet (`?`), persistent Triage Deck with inline VEX/risk
  controls, and refreshed `/welcome` screenshots. Zero-skip Playwright E2E
  (133 passed) and 7 visual regression baselines; measured
  `/dependency-packages` p50 14.34 ms (44.6 ms baseline) and
  `/board/bootstrap` p50 27.48 ms (53.55 ms baseline).

## Shipped in v2.4.x (2026-12-31 - 2027-01-01)

- **Signed intelligence snapshots (`P23-04`, migration `0078`)**: signed
  `parcelot.intel.snapshot.v1` manifests with deterministic snapshot ids,
  per-source digests/timestamps/licenses and Ed25519 signatures; optional
  `since_snapshot_id` delta bundles; import verifies outer+inner signatures
  and payload digests, rejects tampering, requires an applied base for deltas;
  exported/applied snapshots are stored and attached to reports/findings.
- **Mitigation rule generator (`P23-05`, migration `0079`)**: deterministic
  Coraza/ModSecurity SecLang + ingress annotations from advisory version
  evidence and request signatures; log-only default, draft-only creation,
  dual-control admin approval, bounded expiry and revoke; positive/negative
  fixture harness. Never auto-applied.
- **BYO-key connector framework (`P23-06`, migration `0080`)**: tenant-local
  Patchstack, Snyk, Socket and Gen connectors with sealed write-only keys,
  recorded-shaped fixtures, bounded fetch/parse, per-item license/provenance
  and raw digest, Integrations Connectors tab, CLI/MCP and cascade deletion on
  disconnect.
- **Runtime settings workstream (CFG-01..05, migration `0081`)**: typed
  registry for every non-bootstrap config env key, persisted overrides with
  app override > ENV > default precedence and sealed secrets,
  `config.LoadWithOverrides` startup application, admin runtime API, atomic
  0600 managed ENV writeback with drift/sync/backups, Settings -> Runtime UI,
  generated `parcelot settings` CLI verbs and MCP actions, and precedence/
  restart/drift/redaction dbtests.
- **Phase 24 progress (2027-01-01)**: `P24-01` and `P24-06` add [symbol and
  expiring runtime evidence](../architecture/reachability.md) to CI and the
  findings views. Other completed slices include `P24-03` license evidence upgrade
  (`internal/licenseevidence`, SPDX obligations/risk/legal-review states,
  ScanCode/ORT adapters, policy/UI/report evidence) and `P24-07` cross-engine
  correlation dedupe (`internal/ingest.Correlate`, per-engine evidence preserving
  conflicts, ingested-findings correlations response).
- **Verification**: Go unit tests (`internal/settings`, `internal/intel`,
  `internal/mitigation`, `internal/connectors`, `internal/config`),
  race-enabled dbtests for snapshots, mitigation rules, connectors and runtime
  settings, generated OpenAPI client/CLI/MCP docs, `./scripts/verify` static
  gate. Four Playwright tests covered provider selection and runtime settings.
  Seeded browser checks covered settings, connectors, the dependency graph,
  individual findings and package groups at 390px and 1440px in Ink and Paper.
  All 20 checks passed with no page overflow or axe violations. The CLI and
  stdio MCP returned 99 settings and the same four provider keys locally.

## Phase 17 - Deep Autonomy, Speed, Craft & Sovereignty (Complete)

Continuation wave (`T-36`..`T-43`) tracked in
[execution-state.json](../development/execution-state.json). A fresh audit
challenged the previous wave's headline wins and found the next bottlenecks and
truthfulness gaps:

- `/board/bootstrap` is still 53 ms p50 while its component reads are mostly
  1-5 ms: the 200-row `packages` read (one 21 ms query plus JSON decode) and
  the concurrent CTE fan-out dominate. `/dependency-packages` is 35 ms because
  the full CTE is rebuilt twice (summary + page) and aggregated in PostgreSQL.
- No API read path supports `ETag`/`If-None-Match`; the SPA polls every 4-60 s
  unconditionally. Large CSV exports and SBOMs are buffered in memory before
  `c.Data`, and no scan SARIF export exists.
- `PARCELOT_OFFLINE_MODE` does not exist, so "offline" is per-call (`--offline`,
  mirrored ecosystems) rather than one hard egress guard across API, CLI, and
  workers. Autonomy status also classifies hosts with substring checks
  (`strings.Contains(host, "localhost")`, `.local`) and reports a hardcoded
  `api.osv.dev` target even when `PARCELOT_OSV_URL` is overridden.
- Upgrade-confidence registry URLs are hardcoded public HTTPS endpoints; there
  is no private mirror override. Install-script signals exist only in project
  supply-chain evaluation, not in the `ciscan` scan/gate path.
- Deployments come only from parsed Compose/Kubernetes files in git; running
  cluster workload digests cannot be synced or correlated with KEVs.
- The Board plan is component state and disappears on reload; Dependencies only
  computes a consolidation recommendation without a one-click sweep.
- [`apps/web/src/index.css`](../../apps/web/src/index.css) is one 6,208-line file, the Autonomy tab is a static two-column
  list, Triage Deck state is per-mount, there is no global `?` shortcut sheet,
  and `/welcome` screenshots predate the current console.
- Debt and verification: `lockfile_regen.go:58` sandbox shortcut cannot write
  lockfiles, inventory `force` is plumbed halfway, E2E contains conditional
  `test.skip`, default credentials differ between specs, and there are no
  visual regression baselines.

### Tasks

- **T-36 True zero-external-call sovereign mode:** Add
  `PARCELOT_OFFLINE_MODE=true` hard egress guard across API/CLI/workers (block
  public destinations while preserving loopback/private control-plane and local
  provider paths), expose it in `/system/autonomy` and `/meta`, add a one-click
  OSV mirror bootstrap endpoint + Settings action, and add signed air-gap
  bundle export/import endpoints and UI (admin-only, verify before import).
- **T-43 Client cache fidelity and honest autonomy classification:** Send
  `If-None-Match` from the web client for GET responses so 304s reuse body
  without re-parsing; parse hostnames/IPs properly for autonomy
  self-hosted/external classification; report the configured OSV URL and
  offline-mode state instead of hardcoding `api.osv.dev`.
- **T-37 Server-persisted Board plans and sprawl sweeps:** Persist Board
  remediation plans per user/org (`migration 0062`), survive reloads and
  sessions, validate saved keys against current board groups, and add a
  one-click multi-repository consolidation sweep from the Dependencies drawer
  that queues real update/security-fix work with per-repo results.
- **T-38 Backend and DB latency round 2:** Push `/dependency-packages` and
  `/board/bootstrap` under 15 ms p50 (reduce duplicate CTE work, trim JSON
  payload/aggregation, add supporting indexes if needed), add ETag /
  `304 Not Modified` on hot read endpoints, and stream large CSV, SBOM, and a
  new SARIF scan export from the database to the response.
- **T-39 Private registry mirrors and supply-chain gates:** Support private
  registry overrides for upgrade-confidence release age
  (`PARCELOT_NPM_REGISTRY_URL` and sibling vars, validated http(s) with no
  credential leakage in autonomy output), add malicious install-script
  behavioral gates in `ciscan` (suspicious network/shell/obfuscation hooks),
  and automate [`internal/supplychain/signals.go`](../../internal/supplychain/signals.go) EOL/scorecard refresh with truthful
  fallback evidence.
- **T-40 Live cluster workload discovery:** Add
  `POST /api/v1/deployments/cluster-sync` (migration `0063`) to record running
  container digests/refs from Kubernetes/Compose runtimes, correlate them with
  registry digests and runtime-live KEV findings, expose them in deployments
  API/UI and Board inspector/KEV highlighting, and document the payload.
- **T-41 Frontend craft elevation:** Replace the static autonomy summary layout
  with an interactive SVG boundary flow diagram, split the 6,208-line
  [`apps/web/src/index.css`](../../apps/web/src/index.css) into maintainable modules, add a Board posture time-travel
  comparison slider driven by posture snapshots, a global keyboard cheat-sheet
  (`?`), persistent Triage Deck state with inline VEX/risk-acceptance actions,
  and refresh `/welcome` screenshots.
- **T-42 Shortcut elimination and zero-skip verification:** Complete the
  inventory dispatch `force` flag (`handlers_inventory.go:301`), give
  `parcelot-sandbox` a writable-work protocol for lockfile regen (or remove the
  shortcut with real isolation proof), fix `psf/requests`/fixture reliability in
  `scripts/dev-seed` and unify E2E defaults, remove conditional `test.skip`
  from Playwright E2E via deterministic fixtures, add visual regression
  baselines, and keep `./scripts/verify --runtime` green.

Verification: backend tests, race DB tests, 133 zero-skip Playwright E2E tests
(including 8 Phase 17 craft tests and 7 visual baselines), axe checks, and
`./scripts/verify --runtime` pass on the final branch. The `/board/bootstrap`
endpoint reduced p50 from 53.55 ms to 27.48 ms on the local seeded database;
the sub-15 ms target remains open for the board fan-out while
`/dependency-packages` reached 14.34 ms p50.

## Phase 18 - Integration, correctness, speed and craft (v2.1)

Starts from the 18-commit `feat/parcelot-autonomy-perf-polish` branch merged
with open PRs #82 (CI contract), #83 (core foundations) and #84 (GitHub App and
webhooks). Reference/evidence: `docs/development/execution-state.json`.

### Integration and delivery

- [x] **P18-01 Land #82, #83, #84 on one branch.** Merge all three rewrite PRs,
  re-apply this branch's behaviour (offline egress guard, streaming CSV,
  lock-free auth, single-query counts, tightened CSP, new routes), keep the
  build green, and open one PR against `main` that states it contains #82, #83
  and #84. Done when `go test ./...`, `go vet ./...` and `go build` pass on the
  merged head and the PR is open (not draft).
- [x] **P18-02 Re-run the full local gate and PR CI.** `./scripts/verify` and the
  runtime gate pass; every check on the PR head is green except Mira's known
  service failure, which is reported honestly. Done when the check list on the
  final head shows no unexplained red.

### Correctness and trust

- [x] **P18-03 Lockfile false-positive/negative matrix.** Pick 5 real lockfiles
  (npm, Go, Python, Rust, Maven), run Parcelot and `osv-scanner` on the same
  bytes, compare package and finding sets, and explain every difference
  (ecosystem scope, severity normalization, dev/optional filtering, range
  precision). Done when a scripted verification reproduces the comparison and a
  checked-in note records each difference.
- [x] **P18-04 Skipped-test audit.** List every skipped test, enable all that can
  run on this host (git, xmllint, sandbox, DB fixtures), and justify the rest
  with the exact missing prerequisite. Done when `go test -v ./...` emits either
  PASS or a documented justified SKIP with zero hidden skips.
- [x] **P18-05 Agent PR approval and isolation proof.** Prove approval cannot be
  bypassed over API, MCP or CLI; prove an agent worker cannot read or use
  another tenant's credentials; prove the sandbox blocks network egress and
  host filesystem writes. Done when automated checks fail closed on each
  attempt and output is recorded.
- [x] **P18-06 SAML and SCIM hardening proof.** Exercise signature wrapping,
  audience restriction, assertion replay and expiry for SAML; exercise SCIM
  deprovisioning ending active sessions and tokens. Done when tests cover each
  attack and the deprovisioning check revokes access.
- [x] **P18-07 Adversarial review fixes.** Audit the unpushed diff for auth and
  tenant-scope gaps, SSRF, injection, races, unbounded queries, migration
  safety, dead buttons, sample data shown as real, untranslated strings and
  broken loading/empty/error states; fix every real finding. Done when each
  fixed finding has a test or a scripted reproduction.

### Speed

- [x] **P18-08 `/board/bootstrap` under 15 ms p50.** Baseline before change;
  remove the remaining fan-out/aggregation cost without a stale cache (summary
  table or visible-rows-first). Measure before/after at seed size and at 200
  projects / 100k findings. Done when p50 < 15 ms at both sizes or the residual
  limit is reported with numbers.
- [x] **P18-09 Large-portfolio load test.** Generate 200 projects and 100k
  findings; run board, package, findings and triage queries; fix the first
  query or serialization bottleneck that breaks at that scale. Done when the
  generated fixture is reproducible and measured.
- [x] **P18-10 Scan time for one medium repo.** Measure cold and incremental
  end-to-end scan time for a medium repository and reduce the dominant cost by
  at least 50% or report the measured result and blocker. Done when both
  numbers are recorded with the same fixture and command.

### Craft and features

- [x] **P18-11 Split and redesign intelligence, updates and project detail.**
  Rebuild each around the user's question instead of a long vertical dump;
  split the three files (1967, 1776 and 1422 lines). Done when components split
  cleanly, typecheck/build pass, and 1440px/390px light/dark screenshots look
  right with real seeded data.
- [x] **P18-12 "Fix this week" ranked list.** Build a short ranked list from
  exploited-in-the-wild, reachable and fixable findings, each with one safe
  action and the reason it ranks there; expose API, UI and MCP. Done when live
  seeded data renders the ranked list and actions queue real work.
- [x] **P18-13 Scheduled cluster workload sync agent.** Turn operator payload
  posting (`POST /api/v1/deployments/cluster-sync`) into a small scheduled agent
  that reports running workload digests on an interval with status in UI/API.
  Done when the agent runs under the isolated worker boundary and updates live
  workloads without a manual POST.
- [x] **P18-14 External dependency truthfulness.** Verify
  `docs/architecture/external-dependencies.md` against code, and show last
  successful sync and staleness for every external feed in the UI so old data
  never looks current. Done when live stale/fresh states render from API data.
- [x] **P18-15 README and presentation refresh.** Tested copy-paste quick start,
  one-sentence identity, fresh seeded screenshot (no private data), accurate
  claims today. Done when every command and link in the README works.
- [x] **P18-16 Final verification and honest report.** Run backend tests, race
  DB tests, web typecheck/lint/build, Playwright E2E with axe and visual
  baselines, runtime probes; record measured numbers and residual risks. Done
  when the PR body and final report match what ran.

## Phase 19 - Complete CLI and MCP surface (Phase 2)

Starts from `feat/parcelot-v2.1-integration` on branch `feat/phase2-cli-mcp`.
Every non-excluded API operation must be usable from a terminal and by an AI
agent over MCP, with human approval strictly outside MCP.

### Coverage and CLI

- [x] **P19-01 Generated API coverage map and CI check.** Map every API
  operation from `openapi.yaml` to its CLI command, MCP tool, or an explicit
  design exclusion (login/session plumbing, webhook receivers, ingest, worker
  and agent protocol, browser-only streams, human-approval-only endpoints).
  Done when a generated check fails when any new API operation lacks a
  coverage decision and the generated table matches the checked-in file.
- [x] **P19-02 Complete `<noun> <verb>` CLI.** Consistent command hierarchy
  covering every non-excluded operation, `--json` with stable fields, useful
  exit codes, actionable errors, non-interactive without a TTY, profiles and
  token from env/stdin (never an argument), shell completion, `doctor`,
  `--yes` for destructive commands, `--dry-run` previews, and streaming
  watch commands for scans and jobs. Done when tests and live CLI runs cover
  each requirement and no token flag remains.

### MCP

- [x] **P19-03 Task-shaped MCP server with aliases.** Consolidate 54 tools into
  20-40 task-shaped tools grouped by job, keeping every old tool name as a
  callable alias for one release. Add read-only/destructive annotations,
  enums and examples in input schemas, resources for large SBOM/SARIF/scan
  docs, workflow prompts, bounded paginated output with UI links and
  truncation continuation. Done when the tool list is within 20-40 tools,
  old names still dispatch, and schema checks pass.
- [x] **P19-04 Streamable HTTP MCP transport.** Serve MCP over streamable HTTP
  on `parcelot-api` behind normal bearer/session authentication alongside
  stdio `parcelot-mcp`, with session lifecycle, SSE/JSON responses, and the
  same tool authorization as API. Done when a real MCP client completes a
  job over both transports against a live API.
- [x] **P19-05 Safety, tenancy and audit.** Tokens default to read-only and
  writes are opt-in; read-only tokens cannot write through CLI or MCP; one
  org/tenant cannot reach another through CLI or either MCP transport.
  Risky writes return a preview and require explicit confirm; human approval
  endpoints stay outside MCP. Untrusted scan/advisory/repository text is
  marked as untrusted, secrets are never returned, and every agent write is
  audited with token identity. Done when automated tests cover each case.

### Onboarding, UI and proof

- [x] **P19-06 `parcelot mcp install` and client configs.** Support Claude Code,
  Codex, Cursor, OpenCode and VS Code: preview the diff, preserve existing
  config, write safely. Done when tests verify preview, merge and rollback-safe
  write for all five clients.
- [x] **P19-07 Connect page in the web console.** Create scoped tokens, copy
  client configs for each supported client, and show last-connected agent
  timestamp. Done when Playwright verifies 1440/390 widths in Ink and Paper,
  zero overflow, axe clean, and screenshots reviewed.
- [x] **P19-08 Docs and llms.txt.** Generated `docs/cli.md` and `docs/mcp.md`
  from the catalog/spec, `llms.txt`, and updated README/MCP docs. Done when
  docs freshness check passes and every command/link claim is verified.
- [x] **P19-09 Automated E2E proof and metrics.** Automated tests drive a real
  `parcelot-api` on a fresh scratch PostgreSQL database through
  "scan, rank, propose a fix" using ONLY stdio MCP, ONLY streamable HTTP MCP,
  and ONLY the CLI. Report before/after tool count, API coverage % and
  serialized tool-list token/byte size. Done when all three tests run in CI.

## Phase 3 review fix-back (PR #86)

Independent review findings fixed with regression tests:

- [x] **P19-F01 Bounded MCP responses:** Replace unbounded response buffering with a byte-capped writer and cap resource reads at 24 KiB with a clear limit error. Done when oversized adapter and resource probes fail cleanly.
- [x] **P19-F02 MCP session isolation:** Validate initialize before allocating a session, purge only expired sessions when the cap is full, enforce a per-caller cap and reject overflow without evicting active sessions. Done when regression tests keep active sessions alive and malformed initialize stores nothing.
- [x] **P19-F03 External side-effect confirmation:** Mark risky external writes in `decisions.json` and the generated catalog so CLI refuses without `--yes` and previews with `--dry-run`. Done when all 11 operations are covered by CLI tests.
- [x] **P19-F04 Unique MCP action names:** Rename `syncConnection` to `sync_connection` and fail validation on duplicate tool/action mappings. Done when lookup tests prove both sync operations resolve uniquely.
- [x] **P19-F05 Namespace-scoped workload identity:** Add migration `0064` with namespace in the unique key, update the upsert and snapshot key. Done when DB and API multi-namespace tests pass for single and sequential `prune=false` syncs.
- [x] **P19-F06 MCP write audit:** Skip the outer `/api/v1/mcp` write audit and rely on the inner endpoint audit. Done when read-only calls and previews emit zero `api.write` rows and a confirmed write emits exactly one.
- [x] **P19-F07 CLI help safety:** Short-circuit `-h`, `--help` and `help` on special commands with usage and exit 0. Done when logout, login, whoami and ci help tests prove zero writes, requests and prompts.
- [x] **P19-F08 CSV stream errors:** Flush buffered rows and surface callback errors through Gin errors and logs. Done when the error-path test preserves the row and records the error.
- [x] **P19-F09 MCP token redaction:** Redact tokens in formatted error strings and response map keys. Done when adapter and decode regression tests find no raw token.
- [x] **P19-F10 Connect page polish:** Define token name/prefix inline gap, wrap CLI snippets without clipping and fix `parcelot doctor checks` copy. Done when Playwright 1440/390 Ink/Paper checks pass.
- [x] **P19-F11 Jobs timeline readability:** Stack overlapping job intervals into readable sub-rows with a minimum block width. Done when clustered timeline tests show zero overlap and zero clipped labels at 1440/390.
- [x] **P19-F12 Project detail grammar:** Pluralize advisory, package and fixed-version counts for 1 and more, including the minimap hero footer. Done when Playwright verifies singular and plural header and footer copy plus labelled minimap cells.
- [x] **P19-F13 Verification follow-up:** Key MCP sessions by authenticated token or session identity, ignore cookie variants, short-circuit help for legacy CLI aliases, harden Connect token-list/revoke error and focus states, redact tokens before truncation, remove duplicated coverage prefixes, and polish Project detail minimap, mobile Jobs timeline visibility and Settings token layout. Done when regression tests, screenshots at 1440/390 in Ink and Paper, and CI pass.

## Open future directions

These items are intentional follow-ups or deliberate scope boundaries, not
unfinished bugs:

1. **Cluster workload automation:** Feed the existing
   `POST /api/v1/deployments/cluster-sync` API from an in-cluster admission
   watcher or scheduled inventory agent instead of operator-triggered payloads.
2. **Malicious-package behavioral signals:** Deepen install-script,
   publish-time, and policy gate checks alongside OpenSSF malicious-package
   intelligence without attempting to replicate proprietary malware corpora.
3. **License compliance profiles:** Expand normalized SPDX license evidence and
   explicit "needs legal review" policy states without promising legal
   determinations.
4. **Live tenant write validation:** Exercise Bitbucket Cloud/DC and Azure
   DevOps write clients against real hosted tenants in addition to recorded
   fixture suites.
5. **Non-semver range ordering & GHSA delta cursors:** Broader cross-ecosystem
   range comparators and incremental GHSA cursors beyond the newest-1,000 slice.

## Needs the owner

### R-02 Agent apply in production
Requires an agent CLI and its credentials provisioned in the production agent
worker. Until then, agents remain propose-first and the UI explicitly reflects
that state.

### R-03 Name clearance
No formal trademark clearance has been completed for "Parcelot". Run a web,
domain, registry, and trademark search before commercial use.

## Phase 20 - Production reliability follow-up (v2.2.x)

Follow-up from production logs on the self-hosted instance: dependency imports
deadlocked on unordered package merges, NVD syncs reported success with a
truncated 119-day window, GitHub App installations lacked Checks write access
for policy gates, and transient database contention delayed lease heartbeats
and scan-worker claims.

- [x] **T-44 Reliable intelligence refreshes, security news recognition,
  concurrent inventory and GitHub check readiness.** Page the complete NVD
  window (fail closed when `totalResults` is not reached, preserving the
  previous mirror), reject truncated GitHub advisory pagination on rate limits,
  merge dependency packages in deterministic PURL order to eliminate
  concurrent-import deadlocks, tolerate brief database contention in job
  heartbeats and scan-worker claims, request `checks: write` in the GitHub App
  manifest with actionable permission diagnostics in Integrations, and add
  operator-configured RSS/Atom/RDF security-news feeds (`PARCELOT_INTEL_NEWS_FEEDS`)
  that refresh hourly and match packages only through explicit CVE/GHSA IDs.
- [x] **T-45 In-app security-news feed management, discovery, presets, and
  future-ready GitHub App scopes.** Add migration `0066_intelligence_news_feeds`
  and authenticated management APIs/CLI/MCP for organization-managed news feeds:
  curated one-click presets, publisher homepage/RSS/Atom discovery with bounded
  preview metadata, create/update/pause/resume/delete, 24-feed limit, hourly
  scheduler honoring disabled feeds, and environment feeds shown read-only. Add
  the Intelligence -> News feeds tab with one-click recommended setup, custom
  source preview, and feed management. Expand the GitHub App manifest and live
  installation contract with `checks`/`statuses` write, the write scopes already
  used by automation, read-only CI/deployment/package/security-posture scopes,
  and the matching webhook event set; document installation approval and
  reconciliation.

## Next workstream: Settings from app, CLI, MCP and ENV (v2.2)

Status: implemented 2027-01-01 (migration `0081`; API/CLI/MCP/UI and managed
ENV writeback shipped; configuration remains the source of truth in
[configuration contract](../architecture/configuration-contract.md)). Goal:
every runtime setup option is controllable from Settings, `parcelot`
CLI, and MCP; persisted app/CLI/MCP settings win over ENV and update the
managed ENV file. Only bootstrap values stay ENV-only.

- [x] **CFG-01 Typed runtime settings registry.** Declare one registry for every
  non-bootstrap field in `internal/config/config.go`: key, type, default, ENV
  variable, scope, secret flag, validation, hot/restart behavior, and
  bootstrap-only flags. Expose `GET /api/v1/settings/runtime/schema`. Cover
  providers, storage/S3, intelligence/OSV mirrors, registries, quotas,
  scheduling/HA, observability, session/origin, and egress settings. Done when
  registry tests prove every non-bootstrap `PARCELOT_*` plus `SENTRY_DSN`/OTEL
  keys is mapped exactly once and bootstrap-only keys are rejected for write.
- [x] **CFG-02 Persisted overrides and effective resolution.** Add migration `0081` (`instance_settings`; key, non-secret value, sealed
  secret value, revision, updated_by, timestamps), seal secrets with
  `PARCELOT_SECRET_KEY`, and add a new settings package resolver with precedence persisted override >
  ENV > default and cache invalidation on write. Refactor `config.Load` and
  callers to read effective values instead of raw ENV. Done when precedence
  matrix unit tests cover override, ENV drift, unset, secrets, hot reload, and
  restart-required fields.
- [x] **CFG-03 Runtime API, managed ENV writeback, and Settings UI.** Add
  runtime settings GET/PATCH/reset/sync routes with admin/owner RBAC, scopes,
  CSRF, audit redaction, and atomic ENV writeback (`PARCELOT_ENV_FILE`, default
  `/etc/parcelot/api.env`; worker path via `PARCELOT_WORKERS_ENV_FILE`):
  comment/order preservation, mode 0600, symlink refusal, per-file lock,
  bounded backups, and explicit `env_sync` status. Add a schema-driven Runtime
  tab in `apps/web/src/routes/settings.tsx` with source badges, secret
  write-only fields, reset, preview, sync, and restart markers. Done when a
  fresh install sets providers/storage/OSV/observability from the UI without
  editing ENV and tests prove writeback/drift/rollback behavior.
- [x] **CFG-04 CLI and MCP parity.** Add `parcelot settings
  list|get|set|unset|sync|diff|schema` and MCP read/write actions
  `runtime_settings`/`runtime_setting`/`runtime_settings_schema`/
  `runtime_settings_diff` (parcelot_overview) and
  `set_runtime_settings`/`reset_runtime_setting`/`sync_runtime_env`
  (parcelot_config_actions, preserving the 27-tool budget) using the same
  API, scopes, redaction, preview, and confirm rules. Include settings in the
  API coverage map, generated `docs/cli.md`/`docs/mcp.md`/`llms.txt`, and
  Connect docs; keep read-only tokens read-only. Done when CLI, stdio/HTTP MCP,
  and UI each complete the same setup flow and produce identical audit and ENV
  state.
- [x] **CFG-05 Close the ENV-only setup paths and prove it end to end.** Move
  documented provider, storage, observability, intelligence, registry, and
  worker setup flows to settings/CLI/MCP; retain only bootstrap and
  release-lifecycle ENV in runbooks. Add an E2E that starts with bootstrap ENV
  only, configures via UI, CLI, and MCP, survives restart, detects manual ENV
  drift, syncs back, unsets, and verifies secrets never appear in API/CLI/MCP
  responses or logs. Shipped with managed ENV guidance in the production
  runbook, workers guide and `.env.example`; acceptance covered by
  `internal/settings` unit tests and race dbtest
  `TestRuntimeSettingsPrecedenceSealedSecretsManagedEnvAndResetDB` (API +
  simulated restart). The [settings process test](../architecture/configuration-contract.md#verify-settings-across-clients)
  also passed with a real API restart. It verified a UI secret write, CLI
  validation and save, MCP preview and confirmation, a 48-hour session cookie,
  managed file permissions, drift detection and repair, reset and redaction.

**CFG implementation evidence (2027-01-01):** `internal/settings` registry
coverage test maps every non-bootstrap config env exactly once; precedence
matrix/drift/symlink/mode/backup tests in `internal/settings`; race dbtest
`TestRuntimeSettingsPrecedenceSealedSecretsManagedEnvAndResetDB` covers API
precedence, sealed secrets, dry-run, managed ENV comments/0600/drift/repair,
reset, hot reload, secret redaction and simulated restart resolution through
`config.LoadWithOverrides`. Startup application lives in `cmd/parcelot-api`.

## Competitive superiority programme (v3.x, planned)

Full analysis and phased plan:
[competitive-superiority-plan.md](competitive-superiority-plan.md). Covers Gen
Digital, Socket, Snyk, Aikido, Patchstack, and CERT Polska Artemis plus adjacent
leaders, the gap map against build `2.3.0`, ten measurable superiority wedges,
and planned phases 21-32 (`P21-01`..`P32-12`) including the security, malware,
and threat scanning suite (Phase 24: SAST/secrets/IaC/container/DAST engine
ingestion, ClamAV/YARA artifact scanning, indicator matching, opt-in attack
surface modules), live project defense (Phase 29: verified assets, email/DNS
posture and drift, live app checks, authorized DAST, optional passive
`parcelot-sensor` for ARP/DHCP/DNS anomalies, IDS/WAF log ingest), hardening/
response coverage (Phase 30: repository/CI posture, policy-as-code + admission
gate, CBOM/PQC, model/MCP gateway, case management, MFA/step-up, CVSS v4/SSVC,
resilience drills), and the post-quantum programme (Phase 31: crypto agility,
hybrid signing, CBOM engine, HNDL risk ranking, live crypto posture, PQC
migration planner, standards tracker, compliance profiles, HSM custody), and
the optional AI provider integration (Phase 32: encrypted provider connections,
predefined/OpenAI-compatible/local presets, per-project and per-use-case scope,
usage/cost ledger with atomic budgets and hard stops, grounded triage/PR/news/
remediation artifacts, UI/CLI/MCP parity, privacy/injection/egress guards; no
AI provider is ever required and all existing paths work without it). The
plan also includes long-horizon v4/v5
candidates, conceptual data-model and event contracts, deployment topologies,
threat model, effort/milestone/risk/ADR backlogs, coverage audits, SLO
targets, testing/research programme, and adoption/governance plans.

Status: Phases 21-32 core programme implemented across migrations `0001`..`0098` (8 binaries, 2026-12-31 - 2027-01-02); only owner-blocked `R-02` (production agent credentials/CLI) and `R-03` (trademark clearance) remain open:
- `Project Management` hide/unhide, disable/enable, delete with persistent `project_sync_exclusions`, bulk actions, connection `skip_archived_repos`, and `EmptyState` calm knight polish (done; migration `0098`).
- `Wave 7` PQC deepening & Phase 32 AI remainder (done; migration `0097`, `parcelot.hybridsig.v1`, `KeyCustodyProvider`, live `X25519MLKEM768` TLS probe, structured SSH/JWT/TLS/Sigstore/GPG CBOM extractors + fuzz test, informational NIST/CNSA/BSI/NIS2/CRA scorecards, standards watch, [pqc-readiness-drill.md](../operations/pqc-readiness-drill.md), AI model discovery, per-user AI opt-out + optional inline assist cards, invoice reconciliation).
- `Wave 6` policy-as-code admission gate, MCP gateway, model scanning, security cases, MFA/step-up, audit hash chain (done; migration `0096`, `internal/pac`, `internal/mcp/gateway.go`, `internal/aibom/model_scan.go`, `internal/store/cases.go`, `internal/store/audit_chain.go`, `/security?tab=cases`, [policy-as-code-and-cases.md](../architecture/policy-as-code-and-cases.md)).
- `Wave 5` live monitoring, verified assets, log ingest, and passive `parcelot-sensor` (done; migration `0095`, 8th binary `cmd/parcelot-sensor`, `internal/livemon`, `internal/sensor`, `/security?tab=live`, [live-monitoring.md](../architecture/live-monitoring.md)).
- `Waves 1-4` portfolio perf covering index, Ecosystem Wave 2, AARTS/agent-guard, staged remediation campaigns, compliance evidence packs, IAM depth, legal holds, retention, DR/resilience scripts (done; migrations `0091`..`0094`, `internal/deps/ecosystems_wave2.go`, `internal/aarts`, `internal/upgradeconfidence`, `internal/remediation/automerge.go`, `internal/reports/evidence_pack.go`, `scripts/verify-dr`, `scripts/verify-resilience`).
- `P23-04` signed intelligence snapshots (done; migration `0078`, signed `parcelot.intel.snapshot.v1` manifests, delta bundles, verify-before-apply, report/finding snapshot ids).
- `P23-05` mitigation rule generator (done; migration `0079`, SecLang + ingress annotations, log-only default, dual-control approval, expiry/revoke, fixture harness).
- `P23-06` BYO-key connector framework (done; migration `0080`, Patchstack/Snyk/Socket/Gen adapters, sealed keys, tenant-local items with provenance, UI/CLI/MCP, disconnect deletion).
- `P24-01` and `P24-06` tiered reachability and runtime evidence (done, opt-in CI files, persisted provenance, expiry on read, tier labels and pinned fixture measurements).
- `P30-09` CVSS v4.0 + CISA SSVC prioritization & portfolio perf indexes (done; migration `0090`, `internal/intel/ssvc.go` reusing `go-cvss/40`, `POST /api/v1/intelligence/ssvc/evaluate`, SSVC badge in Vulnerabilities UI, measured 200-project/100k-finding benchmark in [performance.md](../operations/performance.md)).
- `P25-01/02` AI-BOM & MCP/skill security scanner (done; migration `0089`, CycloneDX 1.6 ML-BOM, `PARCELOT-AI-001`..`007`, API/CLI/MCP, `/security?tab=aibom`).
- `P30-01/02` GitHub & CI/CD hardening (done; migration `0088`, `PARCELOT-CICD-001`..`008` workflow scanner, read-only GitHub posture auditor with `egress.WrapTransport`, API/CLI/MCP, `/security?tab=posture`).
- `P31-01/02/03/06` post-quantum & cryptographic readiness (done; migration `0087`, `PARCELOT_CRYPTO_POLICY` + `tls.X25519MLKEM768`, ML-KEM-768 hybrid envelope, CycloneDX 1.6 CBOM scanner, Mosca HNDL calculator, migration planner, `/crypto` console UI).
- `P24-12` unified security CLI and `/security` console UI (done; `parcelot scan security|malware|threat`, `/security` 5-tab console with custom controls, DOT export, quarantine dialogs, attack-surface switches, provenance/freshness, Playwright 1440/390 Ink/Paper + axe).
- `P24-13` offline rule and signature bundles (done; Ed25519-signed `parcelot.security.bundle.v1` with YARA/ClamAV/threat feeds/modules, verify-before-apply API/CLI/MCP, freshness endpoint, tamper rejection DB test).
- `P24-10` opt-in attack-surface scanner modules (done; migration `0086`, 7 passive/read-only modules, disabled by default, kill switch, verified non-expired scope + audit trail, URL-prefix check, per-target lock/RPM limit, `egress.WrapTransport`, same-host redirects, API/CLI/MCP).
- `P24-09` threat indicator and feed scanning (done; migration `0085`, exact `domain`/`url`/`ip`/`sha256` matching, benign noise filter, expiry `stale` flags, API/CLI/MCP).
- `P24-08` isolated malware scanning (done; migration `0084`, `internal/malware` portable YARA-subset + EICAR + ClamAV/YARA parsers, `malware-probe` sandbox proof, non-destructive quarantine).
- `P24-11` unified security finding taxonomy, policy actions and quarantine (done; migration `0083`, `internal/secfinding` 12 categories, 5 actions, reversible quarantine, secret redaction, API/CLI/MCP).
- `P24-05` unified security graph and attack paths (done; `GET /api/v1/security-graph`, `GET /api/v1/projects/{id}/security-graph`, DOT export, Board **Reachable in production** lens, CLI/MCP parity).
- `P24-04` Sigstore and attestation verification (done; migration `0082`, offline stdlib `internal/attestation` for Cosign/SLSA/SBOM bundles, `require_verified_provenance` and `require_sbom_attestation` org policy gates, API/CLI/MCP and Settings -> Policy toggles).
- `P24-02` engine consolidation via SARIF/modules (done; `GET /api/v1/modules/adapters` catalog covering SAST/secrets/IaC/DAST/container/license with license boundaries, [six-driver SARIF import](../architecture/ingestion.md#import-a-multi-engine-report), `modules/sarif-adapter` sandboxed execution proof `TestSandboxOptionalEngineSARIFAdapter`).
- `P24-03` license evidence upgrade (done; `internal/licenseevidence` SPDX obligations/risk/legal-review states, ScanCode/ORT adapters, policy violation evidence, dependency graph UI/API and project report JSON/Markdown export).
- `P24-07` cross-engine correlation dedupe (done; `internal/ingest.Correlate` groups same root cause with per-engine evidence preserved, conflict-safe agreement flags, ingested-findings correlations response, tests).
- `P21-01` evidence/risk-signal schema (done on branch `agent/p21-01-evidence-risk-schema`; migration `0070`, typed `risk_signals` + evidence links, per-finding kind/tier/provenance, API/CLI/MCP/UI metadata legend).
- `P23-07` freshness SLO ownership and stale alerts (done on branch `agent/p23-07-freshness-slo`; owner/SLO per source, autonomy freshness alerts, tests/docs).
- `P22-04` malicious-package feed sync and air-gap round-trip (done;
  exact `MAL-*` entries across mirrors, license/version metadata, signed
  `malicious_feed/` bundle payload with subset verification, full/subset
  import, rebuilt matches and `source_provenance.malicious_feed` on findings).
- `P22-05` `parcelot shield` install-time gate (done; CLI wrapper + local proxy shims across 15 managers, local policy/feeds, API risk signals, Ed25519-signed offline decision cache, explicit fail-open/fail-closed, audited overrides, local + API `shield.decision` audit events; decision file-warm p95 125.616 us under 50 ms budget).
- `P22-08` adoption kit (done; GitHub Actions shield composite action, pre-commit hook manifest/script, CI/Compose/Docker examples, docs, demo malicious feed fixture, clean-HOME `scripts/adoption-quickstart` verified against local API + runtime gate).
- `P22-06` shield policy, overrides and scoped exceptions (done; migration `0075`, org allow/block/warn lists + signal-to-policy map + dev/CI/prod profiles, dual-control expiring exceptions with approval/revoke/expiry, effective evaluation endpoint, audit export + SIEM delivery of decisions).
- `P22-07` risk surface UI/CLI/MCP (done; `/packages/risk` package risk page with signals, versions, repositories, evidence and registry coverage; Board `Risky packages` lens from `/packages/risky`; `/shield` events page with decision filters and summary counts; CLI `risk package|packages|registry` + `shield events --decision`; MCP read actions `risky_packages`, `shield_events`, `shield_exceptions`, `shield_exception`; no migration).
- `P22-02` static archive/install-script analyzer (done on branch `agent/p22-02-archive-analyzer`; bounded pure archive inspection, documented `PARCELOT-ARCHIVE-001`..`006`, benign/malicious cross-ecosystem fixtures and false-positive review).
- `P22-01` package risk signal registry and package risk page (done on branch `agent/p22-01-risk-registry`; 10 deterministic signals, registry API/CLI/MCP, fixture package page exposes evidence/docs/completeness).
- `P21-08` low-resource profile measurement (done on branch `agent/p21-08-low-resource-budget`; DB pool default 8, `scripts/bench-low-resource`, checked-in 2-core/2 GiB baseline; 200-project Board residual remains published at 460.11 ms p50).
- `P23-03` watchtower threat watch (done; per-tenant `/watchtower` API/UI timeline/digests with explicit-ID matching for advisory/KEV/EPSS deltas and news, confidence labels, unverified/unlinked news never creating findings, project/window filters, CLI `watchtower get`, MCP `watchtower`).
- `P23-08` public policy gate views and specific PR gate pages (done; migration `0077`, opt-in project/repository/GitHub-account public views with customizable sections/title/expiry and confidential evidence redaction; specific `/gates/{evaluation_id}` check/status links with stored PR metadata resolved once from the forge; `/public/{id}` and `/gates/{id}` public/admin UI at 1440/390 ink/paper with axe coverage; CLI `public-view`/`gate get`; docs [public-views.md](../operations/public-views.md) and [baseten.md](../research/baseten.md)).
- `P23-02` delta event engine (done; migration `0076`, typed advisory/KEV/EPSS/feed/match delta events, staged diff reconciliation, affected-project-only match rebuilds, unchanged-sync debounce, delta runs/events API/CLI/MCP and Prometheus metrics; fixture advisory update re-evaluates only affected project within SLO).
- `P23-01` source expansion and license registry (done; CISA Vulnrichment parser/source, six additional OSV ecosystem exports, optional licensed CSAF 2.0 provider feeds, endoflife.date/Scorecard registry metadata, source license validation rejecting unlicensed mirroring, synchronized provenance and autonomy freshness stale state; manual sync + fixtures).
- `P21-03` generic SARIF/CSAF/generic-finding/OpenVEX ingestion (done on branch `agent/p21-03-generic-ingestion`; migration `0073`, raw/normalized artifacts, dedupe keys, engine provenance, scan-linked findings, VEX assessment import).
- `P21-02` signed module protocol and sandbox execution (done on branch `agent/p21-02-module-protocol`; migrations `0071`/`0072`, signed archive install/list/remove, module scan queue, worker-only sandbox execution with capability-derived policy, reference module and fail-closed probes).
- `P21-05` ecosystem wave 1 parsers + classification/tests (done; pinned
  real-repo corpus entries completed in `P21-05B`: 14 commit-pinned cases for
  Swift, Hex, Conan, Julia, CRAN, Hackage and Helm, [36 cases across 16
  ecosystems](../development/parser-coverage.md), OSV canonical mapping and
  incremental parity proof). The CLI now records unsupported binary Bun
  lockfiles as skipped and blocks incomplete scans by default.
- `P22-03` sandboxed detonation capability (done; migration `0074`, opt-in
  `package-detonation` scan-worker capability with Ed25519 worker signing key,
  sandboxed probe with process/file/network/syscall telemetry, blocked-egress
  and quota proofs, signed report verification, API/CLI/list-get parity;
  findings labelled behavioral evidence, never sole block authority).
- `P21-07` public `/.well-known/agents.json` + served `llms.txt` (done).
- `P21-04` reproducible benchmark harness + checked-in baseline (done; board
  latency requires a live instance/token).
- `P21-06` trust center overview and provenance/gap honesty (done; automated
  release provenance verification remains).
- `P21-08` low-resource profile flag (partial; memory/CPU measurement on
  2-core/2GB still to record).
- `P32` optional AI provider integration (implemented for settings, drafts, model discovery, per-user opt-out preferences, optional inline grounded assist cards on `/vulnerabilities` and `/watchtower`, and invoice reconciliation; full external article/build context ingestion remains optional future work). [Operations guide](../operations/ai-providers.md)
  covers encrypted connections, policies, manual project drafts across seven
  templates, budget reservations, usage, cached artifacts, model discovery,
  per-user opt-out, invoice reconciliation, and CLI/MCP.
