# Changelog

## Unreleased (2027-01-02)

### Added
- **Project lifecycle management & empty-state polish (migration `0098`)**: added hide/unhide, disable/enable, permanent delete with default `block_resync=true` sync exclusions (`project_sync_exclusions`), bulk project actions (`POST /api/v1/project-actions/bulk`), connection `skip_archived_repos` (`PATCH /api/v1/connections/:id`), and `GET /api/v1/projects/:id` / `PATCH /api/v1/projects/:id` / `DELETE /api/v1/projects/:id` / `GET|POST|DELETE /api/v1/project-exclusions`. Hidden and disabled projects stay excluded from portfolio views, Board, Overview, Vulnerabilities, Dependency Index, Security Graph, Watchtower, Intelligence matches, and public views while remaining readable directly; provider sync preserves `hidden`/`disabled` state and skips excluded repos (including by `external_repo_id` across renames) even when GitHub "All repositories" is enabled; push webhooks ignore excluded repos; scans, schedules, and automation reject disabled projects (`409 project_disabled`). Fixed the `EmptyState` calm `<Knight>` overlapping `"Nothing to fix"` inside the 38px `.empty-icon` box and centered the empty project-detail board knight.
- **Wave 7 PQC deepening & Phase 32 AI remainder (migration `0097`)**: added `parcelot.hybridsig.v1` dual-signature container with downgrade rejection (`internal/pqc/hybrid_sign.go`), `KeyCustodyProvider` with `LocalSealedCustody` and mock HSM/PKCS#11 proof (`custody.go`), egress-guarded `ProbeTLS` detecting `X25519MLKEM768` (`live_tls.go`), structured SSH/JWT/TLS-config/Sigstore/GPG CBOM extractors with fuzz coverage (`parsers.go`, `fuzz_test.go`), informational NIST IR 8547 / CNSA 2.0 / BSI TR-02102 / EU NIS2 / EU CRA compliance scorecards (`compliance_profiles.go`), standards watch list (`quantum_watch.go`), and [pqc-readiness-drill.md](docs/operations/pqc-readiness-drill.md). Added `ai.ListModels` provider model discovery, per-user AI opt-out preferences (`GET/PUT /api/v1/ai/preferences`) with optional `InlineAIActionCard` on `/vulnerabilities` and `/watchtower`, and invoice usage reconciliation (`GET /api/v1/ai/usage/reconcile`).
- **Wave 6 policy-as-code admission gate, MCP gateway, security cases, MFA & audit hash chain (migration `0096`)**: added `parcelot.policy.v1` YAML/JSON bundles and `AdmissionReview v1` evaluation (`internal/pac`), static model artifact safety scanning (`internal/aibom/model_scan.go`), MCP gateway tool/RPM/AARTS enforcement (`internal/mcp/gateway.go`), security cases with SLAs, comments, cross-tenant ownership enforcement, and ticket export payloads (`internal/store/cases.go`, `/security?tab=cases`), TOTP/passkey/step-up foundations (`internal/auth`), key rotation helper (`internal/secrets/rotate.go`), and advisory-locked SHA-256 `audit_events` hash chaining with tamper detection (`GET /api/v1/audit-events/verify`). See [policy-as-code-and-cases.md](docs/architecture/policy-as-code-and-cases.md).
- **Wave 5 live monitoring, verified assets & passive `parcelot-sensor` (migration `0095`, 8 binaries)**: added `internal/livemon` (email/DNS/app posture, bounded DMARC XML, syslog/CEF/LEEF/Suricata/Zeek log normalization, asset/KEV/drift/sensor correlation), strictly passive `internal/sensor` + `cmd/parcelot-sensor` (zero Postgres credentials, zero packet injection), `/security?tab=live`, and [live-monitoring.md](docs/architecture/live-monitoring.md).
- **Waves 1-4 perf covering index, Ecosystem Wave 2, AARTS/agent-guard, staged campaigns & enterprise compliance/IAM/retention (migrations `0091`..`0094`)**: added covering index `scan_packages_org_run_purl_path_inc_groups_idx` and Ecosystem Wave 2 parsers (Nix, Conda, CPAN, Bazel, Scala + mobile corpus parity); `internal/aarts` runtime safety hooks, `parcelot agent-guard`, grounded `POST /api/v1/ai/query`, and PR guardrails; staged remediation campaigns, release-note evidence, auto-merge kill switch (`false` default), and `parcelot fix`; `PARCELOT_RETENTION_DAYS`/`PARCELOT_SECURITY_CONTACT`, legal holds, custom IAM roles, CIDR access policy middleware, `/.well-known/security.txt`, compliance evidence packs, module registry CLI, `scripts/verify-dr`, and `scripts/verify-resilience`.
- **Wave D CVSS v4.0 + CISA SSVC prioritization (`P30-09`) and portfolio perf indexes (migration `0090`)**: added `internal/intel/ssvc.go` reusing `github.com/pandatix/go-cvss/40` to compute CISA SSVC v2.1 (`Act` / `Attend` / `Track*` / `Track`) decisions and optional CVSS v4.0 scores, surfaced `ssvc_decision` on `GET /api/v1/findings` and `FindingsTable`, and added `POST /api/v1/intelligence/ssvc/evaluate` with CLI/MCP parity. Added `migrations/0090_portfolio_perf_indexes.sql` and tightened `internal/store/findings.go` (`open_auto`, `eco_pkg_keys`, deferred `paged_details`/`adv_details`); measured before/after numbers recorded in [performance.md](docs/operations/performance.md) (`/findings/packages` p95 `14989.32 ms -> 6250.45 ms`, `/findings/advisories` p50 `3084.97 ms -> 2593.92 ms`).
- **Wave C AI-BOM & MCP/skill security scanner (`P25-01/02`, migration `0089`)**: added `internal/aibom` (CycloneDX 1.6 ML-BOM discovery across AI SDK manifests, `.mcp.json`/`claude_desktop_config.json`, `SKILL.md`, and model artifacts; rules `PARCELOT-AI-001`..`007` covering unpinned MCP launchers, hardcoded secrets, broad capabilities, prompt injection, plaintext HTTP, unsafe pickle weights, and tool poisoning), `aibom_components`/`aibom_findings` tables, API/CLI/MCP parity, and `/security?tab=aibom`. See [ai-bom.md](docs/architecture/ai-bom.md).
- **Wave B GitHub & CI/CD hardening (`P30-01/02`, migration `0088`)**: added `internal/repoposture` (`PARCELOT-CICD-001`..`008` GitHub Actions workflow hardening rules and read-only GitHub repository posture auditor honoring `egress.WrapTransport`), `repo_posture_audits` and `cicd_findings` tables, API/CLI/MCP parity, and `/security?tab=posture` UI. See [repo-posture.md](docs/architecture/repo-posture.md).
- **Wave A post-quantum & cryptographic readiness (`P31-01/02/03/06`, migration `0087`)**: added `PARCELOT_CRYPTO_POLICY` (`classical` | `hybrid_preferred` [default] | `hybrid_required`) in `internal/config` and `internal/settings` with `tls.X25519MLKEM768` hybrid TLS in `internal/egress`, stdlib `crypto/mlkem` ML-KEM-768 + AES-256-GCM + Ed25519 signed envelopes (`internal/pqc/envelope.go`), CycloneDX 1.6 CBOM scanner (`cbom.go`), Mosca HNDL scenario calculator (`hndl.go`, `"CRQC arrival date unknown - scenario-based planning"`), prioritized migration planner (`planner.go`, NIST IR 8547 / CNSA 2.0 / BSI TR-02102 / EU CRA, `"not legal advice"`), `/crypto` console page, and API/CLI/MCP parity. See [post-quantum.md](docs/architecture/post-quantum.md).
- **P24-12 unified security CLI and `/security` console UI**: added local offline `parcelot scan security|malware|threat` subcommands (preserving `parcelot scan list|get|start|...` catalog dispatch) with `--rules`, `--indicators`, `--json`, `--no-eicar`, and `--fail-on`. Added the `/security` console page with five tabs (Overview & Attack Paths with DOT download, Malware & Quarantine with reversible confirmation dialogs, Threat Feeds with `Stale` badges, Attack Surface with opt-in/kill-switch toggles and scope management, Provenance & Offline Bundle Freshness), registered in navigation, command palette, and Playwright accessibility/E2E suites.
- **P24-13 offline rule and signature bundles**: `internal/airgap/security_bundle.go` packages YARA rule sets, ClamAV metadata, threat indicator feeds, and optional signed `parcelot.module.v1` archives into Ed25519-signed `parcelot.security.bundle.v1` bundles with per-payload SHA-256 and license metadata verification before import. Added `POST /api/v1/airgap/security-bundles/export`, `POST /api/v1/airgap/security-bundles/import`, `GET /api/v1/airgap/security-bundles/freshness`, CLI/MCP parity, and tamper-rejection DB test. See [offline-security-bundles.md](docs/architecture/offline-security-bundles.md).
- **P24-10 opt-in attack-surface scanner modules (migration `0086`)**: `internal/attacksurface` adds 7 safe read-only exposure modules (`dns_email_posture`, `tls_config`, `exposed_vcs`, `directory_index`, `security_headers`, `dangling_dns`, `cms_exposure`) disabled by default behind an org opt-in toggle, global kill switch (`409`), verified non-expired scope enforcement (`403` + audit trail), per-target locking (`409`) and RPM throttling (`429`), strict URL-prefix matching, `egress.WrapTransport`, offline DNS fail-closed guard, and same-host redirect restriction. API/CLI/MCP parity. See [attack-surface.md](docs/architecture/attack-surface.md).
- **P24-09 threat indicator and feed scanning (migration `0085`)**: `internal/threatioc` extracts canonical `domain`/`url`/`ip`/`sha256` indicators with benign noise filtering and performs exact-only matching against tenant-local feeds with explicit provenance, confidence, and `stale=true` expiry flags. API/CLI/MCP parity. See [threat-indicators.md](docs/architecture/threat-indicators.md).
- **P24-08 isolated file, binary, and artifact malware scanning (migration `0084`)**: pure-Go `internal/malware` (portable YARA-subset matcher, dynamic benign EICAR marker, bounded `.tar`/`.tar.gz`/`.zip` member inspection, external `clamscan`/`yara` output parsers), `parcelot-scan-worker malware-probe` executed under rootless `bubblewrap` read-only/no-network isolation (`TestSandboxMalwareScanIsolation`), `malware_rule_sets` (SHA-256, license, freshness), non-destructive `malware_findings` with policy-driven auto-quarantine flags, API/CLI/MCP parity. See [malware-scanning.md](docs/architecture/malware-scanning.md).
- **P24-11 unified security finding taxonomy, policy actions, quarantine, and secret redaction (migration `0083`)**: `internal/secfinding` normalizes findings across 12 canonical categories, enforces untrusted-data notices, scrubs secret tokens/PEMs/URL creds, and evaluates 5 policy actions (`notify`, `warn`, `block_install`, `fail_gate`, `quarantine_flag`) per environment. Added `security_policy_rules`, reversible `finding_quarantines` (never deletes raw artifacts), API/CLI/MCP parity. See [security-taxonomy.md](docs/architecture/security-taxonomy.md).
- **P24-05 unified security graph and attack paths**: `internal/secgraph` builds deterministic `parcelot.secgraph.v1` chains (`project -> package -> advisory -> image -> deployment -> runtime_workload -> owner`) with ranked scores, evidence links, and Graphviz DOT export (`GET /api/v1/security-graph`, `GET /api/v1/projects/{id}/security-graph`, CLI `graph query` / `project graph`, MCP `parcelot_search_risk:security_graph` / `parcelot_get_project:security_graph`, and Board **Reachable in production** lens). See [security-graph.md](docs/architecture/security-graph.md).
- **P24-04 offline Sigstore, SLSA, SBOM, and Cosign attestation verification (migration `0082`)**: pure-Go stdlib `internal/attestation` verifies Sigstore bundles, DSSE in-toto statements (SLSA v0.2/v1, CycloneDX/SPDX SBOM attestations), and Cosign simple signatures offline with fail-closed chain/digest/tamper handling. Persisted in `artifact_attestations`; `org_policies` gains `require_verified_provenance` and `require_sbom_attestation` gates (`provenance_unverified` / `sbom_attestation_missing` violations), API/CLI/MCP parity, and Settings -> Policy toggles. See [attestations.md](docs/architecture/attestations.md).
- **P24-02 engine consolidation via SARIF/modules**: curated optional engine adapter catalog (`internal/ingest.EngineAdapters`, `GET /api/v1/modules/adapters`, CLI `module adapters`, MCP `parcelot_search_scans:module_adapters`) across SAST/secrets/IaC/DAST/container/license with license/redistribution boundaries in `docs/research/licensing.md`, six-driver SARIF import with independent driver/version/image attribution and `scan_request_id` correlation links, and stdlib `modules/sarif-adapter` module with rootless sandbox execution proof (`TestSandboxOptionalEngineSARIFAdapter`).
- **P24-01 and P24-06** add [tiered reachability](docs/architecture/reachability.md). The CLI accepts captured govulncheck output and expiring module or affected-function observations. Findings and package groups show the evidence tier. Filters and counts revert to static evidence at expiry.
- **P24-03 license evidence upgrade**: `internal/licenseevidence` (`parcelot.license.evidence.v1`) normalizes SPDX declarations/expressions into category, risk, obligations and explicit legal-review states (`not_required`, `recommended`, `needs_legal_review`, `unknown`) with a not-legal-advice rationale; bounded ScanCode and ORT JSON adapters with recorded fixtures; policy violations/warnings carry structured `license_evidence` and rationale (including a `license_needs_legal_review` warning for allowed review-required licenses); dependency graph API/UI shows evidence and review state; project report JSON/Markdown exports license counts, evidence table and rationale. See [license-evidence.md](docs/architecture/license-evidence.md).
- **P24-07 cross-engine correlation and conflict-safe dedupe**: `internal/ingest.Correlate` groups findings by root cause (vulnerability id, PURL, path/line) while preserving every engine's evidence entry and raw evidence map; severity/location disagreements are explicit `conflicting` reasons with highest summary severity, agreeing engines are `unanimous`, and distinct packages never collapse. `GET /projects/{id}/ingested-findings` returns `correlations` and `correlation_summary`; OpenAPI/client and unit tests updated.
- **P23-04 signed intelligence snapshots (migration `0078`)**: air-gap exports write `snapshot/manifest.json` (`parcelot.intel.snapshot.v1`) with deterministic snapshot id, per-source digest/item count/data_as_of/license/attribution/redistribution metadata and Ed25519 signature; `POST /api/v1/airgap/export` accepts `since_snapshot_id` for delta bundles (404 `no_snapshot_delta` when unchanged); import verifies outer+inner signatures and every payload digest, rejects unreferenced/tampered payloads and requires an applied base for deltas (409 `snapshot_base_missing`); exported/applied snapshots are stored per org and the latest applied snapshot id is attached to project, portfolio, compliance and executive reports plus findings responses.
- **P23-05 approval-gated mitigation rules (migration `0079`)**: `internal/mitigation` generates deterministic Coraza/ModSecurity SecLang and ingress annotations from advisory version evidence and request signatures; log-only default, draft-only creation, dual-control admin approval, bounded expiry tied to version evidence, revoke, fixture harness proving positive block and benign allow; API list/get/create/approve/revoke, generated CLI/MCP catalog, and docs `docs/architecture/mitigation-rules.md`.
- **P23-06 BYO-key connector framework (migration `0080`)**: tenant-local Patchstack, Snyk, Socket and Gen connectors with recorded-shaped fixtures, bounded fetch/parse, auth headers, key redaction, HTTPS/base-URL validation and cloud-metadata refusal; sealed write-only API keys, normalized items with license/redistribution/provenance/raw digest, sync preserving previous items on failure, cross-tenant isolation, immediate cascade deletion on disconnect, API/CLI/MCP surfaces and Integrations -> Connectors UI; docs `docs/architecture/byo-connectors.md`.
- **CFG-01..05 runtime settings registry, overrides and managed ENV (migration `0081`)**: typed registry covering every non-bootstrap config env key; persisted `instance_settings` overrides with app override > ENV > default precedence and sealed secrets; `config.LoadWithOverrides` startup application; admin runtime API (schema/list/value/diff/put dry-run/delete reset/sync) with per-key audit; atomic 0600 managed ENV writeback preserving comments/order/unmanaged keys with flock, symlink refusal, backups and drift status; Settings -> Runtime UI; generated `parcelot settings list|get|set|unset|sync|diff|schema` CLI verbs and MCP read/write actions with preview/confirm; precedence/restart/drift/redaction tests and dbtest restart resolution.

### Fixed
- Multi-engine SARIF imports keep each driver's name and version. Unrelated rules on one line and findings from different images stay separate. Reports from the same engine cannot establish unanimous agreement. Each evidence entry links to its scan request. Correlation keys are opaque and change with this release.
- The CLI now reports binary Bun lockfiles as skipped and blocks incomplete scans by default. Previously a checkout with only that lockfile passed with zero files counted.
- Runtime settings now redact the database URL, NVD API key, Sentry DSN and OTLP headers in settings reads or previews. The CLI accepts `settings set` without a flag collision. Use `--dry-run` for local preview and `--dry_run --yes` for server validation. The new `just settings-e2e` test covers a real API restart, drift repair and reset.
- The connector catalog now uses the documented JSON keys so all four providers appear in Integrations. Long managed ENV paths wrap on mobile.
- Go call evidence now matches the affected module, version and advisory. A caller function cannot promote a package-only trace.

### Changed
- **Documentation and version parity**: AGENTS.md, README, roadmap, architecture overview, trust center, external dependencies, production runbook, configuration contract and execution ledger updated for migrations `0001`..`0081`, the Phase 23 completion and the runtime settings workstream.

## v2.4.0 (2026-12-31)

### Added
- **P23-08 public policy gate views and specific PR gate links** (migration `0077_public_views_and_gate_pr_metadata.sql`): opt-in public views scoped to a project, repository (`repo_full_name`), or GitHub account (`account_login`), disabled by default with customizable title/subtitle/sections and optional `expires_at`. Admin API/CLI (`public-view list|upsert|update|delete`) manages views; unauthenticated `GET /api/v1/public/views/{public_id}` and `GET /api/v1/public/gates/{id}` serve only active views, redacting violation evidence for confidential repositories and never exposing disabled/expired links. Policy gate checks/statuses/comments now link to the specific gate evaluation (`/gates/{evaluation_id}`) instead of the generic project, persist PR metadata (`pr_number`, `pr_url`, `pr_title`, `pr_state`, `pr_author`, `pr_base_ref`, `pr_head_ref`, `pr_merged`, `pr_metadata_at`) resolved once from the forge (including commit-to-PR lookup when `pr_number` is absent and 5-minute freshness reuse), and include the PR reference in gate text where disclosure permits. New `/gates/:id` and `/public/:publicId` pages in ink/paper at 1440/390, Settings -> **Public views**, project Settings compact controls, and gate links in project detail; Playwright axe/public-view coverage. Baseten research and adopted expiring-share pattern documented in [docs/research/baseten.md](docs/research/baseten.md) and [docs/operations/public-views.md](docs/operations/public-views.md).
- **P23-03 watchtower threat watch**: per-tenant brief at `GET /api/v1/watchtower?days=30&project_id=...` with summary counts, daily digests, and timeline of relevant advisory/KEV/EPSS delta events, explicit-identifier matched news (`confidence=medium`, `match_basis=headline_identifier`), and clearly marked unverified/unlinked news that never creates findings or matches. New `/watchtower` UI timeline with window/repository filters, digest cards, confidence/kind tags and project/evidence links at 1440/390 ink/paper; CLI `watchtower get`, MCP `parcelot_search_intelligence:watchtower`, API/client/docs regenerated. Docs updated.
- **P23-02 delta event engine** (migration `0076_intelligence_delta_events.sql`): source syncs stage and diff rows instead of deleting the mirror, emitting typed `intelligence_delta_events` (`advisory.added/changed/removed`, `kev.changed`, `epss.changed`, `feed.synced/unchanged/failed`, `match.added/removed/changed`) and recording `intelligence_delta_runs` (`applied`/`debounced`/`failed`, changed items, affected projects, events, duration/SLO). Incremental match re-evaluation finds affected projects from old/new ids and aliases overlap and rebuilds only that source's matches for those projects; unchanged syncs debounce without touching matches; Prometheus metrics for events, runs, affected projects and duration; API `GET /api/v1/intelligence/delta` with CLI `intelligence delta-list` and MCP `parcelot_search_intelligence:delta_events`. Docs updated.
- **P23-01 source expansion and license registry**: added `cisa-vulnrichment` (CISA Vulnrichment CVE ADP records from repository ZIP, streaming parser with SSVC/CWE normalization), six additional per-ecosystem OSV exports (`osv-npm`, `osv-maven`, `osv-rubygems`, `osv-nuget`, `osv-composer`, `osv-pub`) with explicit per-record licenses/attribution and URL overrides, optional licensed CSAF 2.0 provider feeds (`PARCELOT_INTEL_CSAF_PROVIDERS`, strict CSAF document/array parser), license/attribution/redistribution/freshness registry metadata for endoflife.date and OpenSSF Scorecard, and `internal/intel.ValidateSourceDefinition(s)` which rejects unlicensed/unknown/attributed-missing sources before mirroring; `/intelligence/sources` and `/system/autonomy` freshness rows expose provenance, license and stale state; docs updated.
- **P22-08 adoption kit**: composite GitHub Action `integrations/github-actions/shield/action.yml` for `parcelot shield` install-gate jobs, `.pre-commit-hooks.yaml` + `scripts/pre-commit-parcelot` offline scan hook, docs/integrations/adoption-kit.md with GitHub Actions/GitLab CI/pre-commit snippets, `examples/adoption/docker-compose.yml` Compose demo, `examples/adoption/shield-demo/` real malicious feed/policy/fixture package, and `scripts/adoption-quickstart` clean-HOME proof that verifies health/meta/package-risk/shield-events endpoints and blocks evil-fixture@1.0.0 with exit 6 before the package manager runs.
- **P22-07 risk surface UI/CLI/MCP**: package risk page at `/packages/risk?subject_key=<purl>` shows signals with confidence/license/evidence/docs, inventory versions and repositories, and registry coverage (missing signal ids) backed by `GET /api/v1/packages/risk` returning `package`, `versions` and `repositories`; Board gains a `Risky packages` lens powered by `GET /api/v1/packages/risky` (active non-expired package signals grouped by PURL with severity summary); `/shield` lists shield decisions with search, subject and decision filters, flags, summary counts and package links; CLI aliases `parcelot risk package|packages|registry` and `shield events --decision`; MCP `parcelot_search_risk` adds `risky_packages`, `shield_events`, `shield_exceptions` and `shield_exception`; docs in [package-risk-signals.md](docs/architecture/package-risk-signals.md) and [shield.md](docs/architecture/shield.md).
- **P22-06 shield policy, overrides and exceptions** (migration `0075_shield_policy.sql`): org-scoped shield policy with allow/block/warn lists, validated signal-to-policy mapping over the P22-01 risk registry, dev/CI/prod profiles and fail mode; effective evaluation endpoint using stored package risk signals, profiles and active exceptions; scoped expiring exceptions with dual-control approval (requester cannot approve own request, DB check), reject/revoke, computed expired status and audit trail; `shield.decision` and `shield.exception.*` audit events flow through audit CSV export and existing SIEM streaming. Docs: [shield-policy.md](docs/architecture/shield-policy.md).
- **P22-05 `parcelot shield` install-time gate**: CLI wrapper and local PATH-shim proxy mode for npm/pnpm/yarn/bun, pip/pip3/uv/poetry, cargo, go, gem, composer, dotnet and pub. Evaluates local `parcelot.shield.policy.v1` allow/warn/block lists and local malicious feeds (`parcelot.shield.feeds.v1`), control-plane package risk signals, explicit fail-open/fail-closed behavior, audited `--allow` overrides and clear terminal explanations with override path; blocked installs exit code 6 before the manager runs. Offline Ed25519-signed decision cache (tamper rejected) and local JSONL audit; online decisions post to `POST /api/v1/shield/events` recording `shield.decision` audit rows with `GET /api/v1/shield/events` listing. Decision file-warm p95 125.616 us (budget 50 ms). Docs: [shield.md](docs/architecture/shield.md), [performance.md](docs/operations/performance.md).
- **P22-04 malicious-package feed sync and air-gap round-trip**: `kind=malware` / `total_malware` now cover exact `MAL-*` entries across the OpenSSF/GitHub malware, PyPA, RustSec, GoVulnDB and OSV mirrors, and matched findings carry deterministic `source_provenance.malicious_feed` with source key, license, normalization version, upstream revision, evidence URL and match confidence. Air-gap bundles now include `malicious_feed/sources.json` and per-source JSONL snapshots with license/version/digest metadata; mirrors over 10,000 items export only `MAL-*` as a verified subset, import validates metadata/signatures/digests, full snapshots round-trip exactly, subsets merge without dropping non-malicious rows, and matches/provenance are rebuilt offline. Docs: [vulnerability-intelligence.md](docs/architecture/vulnerability-intelligence.md), [ci-cd.md](docs/integrations/ci-cd.md).
- **P21-05B pinned real-repo corpus for ecosystem wave 1**: `scripts/parser-corpus.json` now pins 14 commit-pinned, SHA-256-checked real repository lockfiles for Swift, Hex, Conan, Julia, CRAN, Hackage and Helm (36 cases across 16 ecosystems). `scripts/verify-parser-corpus` tracks `osv_indexed=false` for ConanCenter and Helm (no OSV advisory database) and the incremental monorepo proof covers every workspace; canonical OSV ecosystem names for the new parsers are mapped in `internal/ciscan`.
- **P22-03 sandboxed package detonation** (migration `0074_detonation.sql`): opt-in `package-detonation` scan-worker capability (`PARCELOT_SCAN_WORKER_DETONATION_ENABLED`, Ed25519 `PARCELOT_SCAN_WORKER_DETONATION_SIGNING_KEY`, worker-registered `capabilities.detonation_public_key`) runs package-declared install hooks only inside `parcelot-sandbox --detonation-runtime` with none/controlled egress, cgroup memory/PID/CPU limits, tmpfs disk quota and timeout cancellation; probe emits `parcelot.detonation.v1` with process/file/network telemetry, blocked-syscall posture, limits and explicit `behavioral_evidence=true`/`block_authority=false`. Worker-signs reports; API verifies signature and deterministic findings, rejects tampering (422), persists signed reports in `detonations`; endpoints `POST /projects/{id}/detonations`, `GET /detonations`, `GET /detonations/{id}` plus CLI `detonation create|list|get` and MCP read actions. Docs: [detonation.md](docs/architecture/detonation.md).
- **P23-07 freshness SLO ownership and alerts**: every intelligence source definition now declares an owner and freshness SLO (`internal/intel` test enforces every source), `/system/autonomy` freshness entries expose `owner`, `freshness_slo` and stale-after seconds plus `freshness_slo.stale_count`/`alerts` for stale required feeds, with docs in `docs/architecture/external-dependencies.md`. Existing Settings freshness UI renders stale/fresh states from the same data.
- **P22-02 static package archive and install-script analyzer**: pure `internal/archiveinspect` for `.zip`/`.tgz`/`.tar.gz` archives across npm/PyPI/Cargo/Go/RubyGems/Composer/NuGet/Pub with bounded safe parsing, redacted findings, six documented rules `PARCELOT-ARCHIVE-001`..`006` (network, shell chains, credential paths, obfuscation, lifecycle hooks, embedded binaries), benign/malicious cross-ecosystem fixture corpus and false-positive review in [static-archive-analysis.md](docs/architecture/static-archive-analysis.md).
- **P22-01 package risk signal registry**: deterministic registry (`internal/risk/registry.go`) of 10 explainable signals (advisory match, malicious feed, install script, age/version burst, maintainer change, typosquat, dependency confusion, missing provenance, obfuscated/binary payload, license policy) with id/version/explanation/confidence/evidence/license/docs; pure `EvaluatePackageSignals`; `GET /api/v1/risk-signals/registry` and `GET /api/v1/packages/risk?subject_key=<purl>` package risk pages with registry coverage/missing IDs; CLI `risk-signal registry` / `package risk`; MCP `package_risk` read action; docs in [package-risk-signals.md](docs/architecture/package-risk-signals.md).
- **P21-08 low-resource budget and measurement**: `PARCELOT_LOW_RESOURCE=true` now also defaults `PARCELOT_DB_MAX_CONNS` to 8 when unset (explicit value wins), reproducible `scripts/bench-low-resource` / `just bench-low-resource` runs the 200-package offline fixture under a 2-core/2 GiB systemd user scope and records wall p50/p95, peak RSS and CPU time in `docs/operations/low-resource-baseline.json` (p50 35.502 ms, p95 37.726 ms, peak RSS 15.88/16.01 MiB, CPU 10.0 ms).
- **P21-03 generic SARIF/CSAF/CycloneDX/SPDX ingestion** (migration `0073_ingested_findings.sql`): strict SARIF 2.1.0, `parcelot.findings.v1` generic finding JSON, CSAF 2.0 and OpenVEX 0.2.0 imports with immutable raw/normalized artifacts, deterministic dedupe keys, engine provenance, scan-linked `ingested_findings` records and governed assessment mapping; API `POST /projects/{id}/imports/sarif|findings|csaf|vex` and `GET /projects/{id}/ingested-findings`; CLI `project sarif-import|findings-import|csaf-import|vex-import|ingested-finding-list`; docs in [ingestion.md](docs/architecture/ingestion.md).
- **P21-02 signed module protocol and sandbox execution** (migrations `0071_modules.sql` and `0072_module_scan_type.sql`): strict `parcelot.module.v1` signed manifest (Ed25519 via `PARCELOT_MODULE_TRUSTED_KEYS`), bounded `.tar.gz` archive validation, manifest/archive digest pinning in artifact storage, org-scoped install/list/remove API with audit, CLI `parcelot module list|install|remove`, MCP read/opt-in-write parity, and `POST /api/v1/projects/{id}/module-scans` queueing `scan_type=module` work only to module-capable workers. Workers execute the entrypoint only inside `parcelot-scan-worker` + `parcelot-sandbox` with manifest-derived network/write policy (`--read-only-work` when no write capability), ingest `parcelot.module.output.v1` as normalized findings with module provenance, and fail closed on undeclared network/workspace writes. Reference module source in `modules/example`; docs in [modules.md](docs/architecture/modules.md).
- **P21-01 evidence and risk-signal schema** (migration `0070_risk_signals.sql`): typed, org-scoped `risk_signals` with `risk_signal_evidence` links (evidence type/ref/description/SHA-256), required license, confidence, bounded detail, expiry and admin/write audit; per-finding `finding_kind`, `reachability_tier` and `source_provenance` columns on `scan_findings` with legacy defaults that leave existing dependency findings and evidence-quality rationale unchanged; extended `EvidenceQuality` with explicit `finding_kind` and `reachability_tier`; `GET/POST /api/v1/risk-signals`, `GET /api/v1/risk-signals/legend`, CLI `parcelot risk-signal list|legend|create`, MCP read/opt-in-write actions, and UI finding-metadata legend inside the evidence-quality panel. Docs: [risk-signals.md](docs/architecture/risk-signals.md).
- Dependency parser coverage for Swift (`Package.resolved` v1/v2), Elixir (`mix.lock` Hex entries), Conan (`conan.lock` v1/v2), Julia (`Manifest.toml`), R (`renv.lock` repository packages), Haskell (`cabal.project.freeze`/`cabal.config` and `stack.yaml.lock`), Helm (`Chart.lock`), CocoaPods (`Podfile.lock`), and Carthage (`Cartfile.resolved`), with inventory/ciscan classification and parser tests. Non-repository or unpinned entries are skipped with explicit warnings.
- Public agent discovery endpoints: `GET /.well-known/agents.json` (schema `parcelot.agents.v1`: transports, auth, MCP counts, safety metadata; no tenant data/secrets) and `GET /llms.txt` served from the generated embedded index. Generated `internal/agentsurface/llms_gen.go` keeps the served text identical to `llms.txt`.
- Reproducible benchmark harness `scripts/bench-compare` / `just bench-compare`, with a checked-in 200-package offline scan baseline in `docs/operations/benchmark-baseline.json`, optional authenticated board-bootstrap timing, and documentation in `docs/operations/performance.md`.
- Trust center overview (`docs/operations/trust-center.md`): trust boundaries, data flows, shipped controls, provenance status, honest gaps, and customer due-diligence checklist; linked in the `/docs` reader. `SECURITY.md` supported versions updated to `2.3.x`.
- Low-resource profile via `PARCELOT_LOW_RESOURCE=true`: defaults in-process orchestration concurrency to 1 unless `PARCELOT_JOB_CONCURRENCY` is explicitly set; invalid boolean values fail startup. Documented in `docs/operations/performance.md`.
- Optional AI provider integration design (Phase 32 + section 22 of the competitive plan, ADR 0004): disabled by default, org/project/use-case scoped, encrypted write-only provider keys, predefined OpenAI-compatible/Anthropic/Gemini/Azure/local presets, usage/cost ledger with atomic budgets and hard stops, grounded cited artifacts, UI/CLI/MCP parity, and privacy/prompt-injection/egress guards. Foundation package `internal/ai` ships provider presets, normalized protocol adapters (OpenAI-compatible, Azure OpenAI, Anthropic, Gemini), endpoint validation/SSRF guards, error redaction, normalized token usage, versioned pricing/cost estimation, budget semantics, and use-case scope policy with fixture tests.
- Migration `0068_optional_ai_providers` and backend surfaces for optional AI configuration: org-scoped provider CRUD with AES-256-GCM sealed write-only API keys, presets listing, a bounded `test connection` call that records usage, org/project AI policies (disabled by default, `all_projects` or per-project scope, use-case allowlist, model overrides, token/cost budget fields, hard-stop/alert threshold), and an org/project/use-case usage summary API. All operations are generated into the CLI (`parcelot ai provider-*|policy-*|project-policy-*|usage-summary`) and MCP tools with preview/confirm rules.
- Settings -> **AI providers** tab (admin): optional-by-default notice, provider table and create/edit form (preset picker, protocol, base URL, model, API version, write-only API key, enabled), test connection, clear stored key, delete with confirmation; organization AI policy form (enable, all-projects scope, use-case checkboxes, daily/monthly token and USD cost budgets, hard-stop, alert threshold); per-project override editor; and usage/cost summary with unknown-cost/error counts. Added Playwright `e2e/ai-settings.spec.ts` (6 tests covering 1440/390 ink/paper health, create/test/clear/delete, policy save/restore) and axe accessibility route coverage for `/settings?tab=ai`; screenshots checked at 1440/390 ink/paper with zero horizontal overflow. Refreshed the autonomy visual-regression baselines for the new settings nav item (`autonomy-ink-1440`, `autonomy-paper-390`) after local E2E-seed reproduction.
- Migration `0069_ai_analysis` adds optional queued, cited project drafts, org/project/use-case reservations, token and USD limits, operator prices, usage provenance, scoped caching and automatic provider disablement. Drafts are manual and metadata-only. Settings, API, CLI and MCP share this workflow. CLI and MCP previews redact provider keys. See [the AI operations guide](docs/operations/ai-providers.md).

## v2.3.1 (2026-12-30)

### Changed
- Portfolio findings, packages, advisories, portfolio reports, alerts/digests, CI ingest active/gate counts, Fix this week, Board packages, and GitHub automation now share one active-finding definition: independent `not_affected_semver_range`/`not_affected_ecosystem_range` verdicts and live `not_affected`/`fixed` assessments are excluded from active counts and default portfolio listings. Findings summaries report excluded rows separately as `not_affected`; `PortfolioFinding.active` is exposed; raw project/scan findings evidence and project report evidence bundles still preserve every row with its range verdict and VEX assessment.
- `GET /api/v1/findings` (and packages/advisories) accepts `include_suppressed=true`, `range_evaluation`, and `assessment_state` filters, and CSV exports include `range_evaluation` and `active`. CLI `parcelot findings` exposes `--include-suppressed`, `--range-evaluation`, and `--assessment-state` with top-level triage command help for `project-assessment` and `risk-acceptance`.
- `parcelot-scan-worker` supports `--version`, and the scan-worker Dockerfile now stamps the release version/commit build metadata like the API image.

### Fixed
- Quick scans and project findings no longer count OSV API matches whose independent range evaluation says the version is not affected as active medium findings; both the OSV API path (which preserves the asserted match as not-affected evidence) and the local OSV mirror path (which emits only confirmed matches) report zero active findings for the same advisory/version.
- Systemd scan-worker hosts can track the same release/commit as a Compose-updated API via `scripts/install-scan-worker --api-url ...` (checksum- and version/commit-verified install of worker + sandbox), with rollout checks documented in the production runbook and workers guide.
- Runtime verification now expects a fixed/not-affected assessment to be excluded from active portfolio report counts (`not_affected_findings` / `not_affected`) while remaining present in project report evidence.

## v2.3.0 (2026-12-29)

### Added
- **Evidence quality** for findings, reports, exports, and the console: deterministic grade L1–L4 plus `verified`/`corroborated`/`unverified`/`contested` verification, rationale, counterevidence, and gaps derived from immutable scan, OSV range, reachability, mirror, and VEX facts. Added to `PortfolioFinding`, `ScanFinding`, `ReportFinding`, CSV columns, and the advisory inspector/findings tables.
- **Claim-guarded Markdown project reports**: `GET /projects/:id/report?format=markdown` plus console **Report Markdown** export, with absolute-claim rejection, heading-injection neutralization, and inline escaping for untrusted project/advisory values.
- **Embedded offline CWE taxonomy pack** (957 entries, MITRE CWE 1000 CSV export with source URL, license, retrieval date, and SHA-256 provenance). New `GET /api/v1/taxonomy/cwe` lookup, CLI `parcelot taxonomy cwe`, MCP `parcelot_search_intelligence:taxonomy`, clickable CWE tags in the console, and migration `0067_intelligence_item_cwes` persisting CWE IDs parsed from KEV/NVD/GHSA/OSV into intelligence items, match signals, and portfolio findings.
- In-app **Intelligence -> News feeds** management (migration `0066_intelligence_news_feeds`): one-click curated security-news presets, publisher homepage or direct RSS/Atom/RDF URL discovery with preview metadata, create/update/pause/resume/delete, up to 24 custom feeds per organization, and hourly refresh that skips paused feeds while keeping their items searchable. Environment feeds from `PARCELOT_INTEL_NEWS_FEEDS` appear read-only alongside custom feeds.
- News feed management parity across the API (`/intelligence/feeds` plus presets, discover, apply-presets, and update/delete), CLI (`parcelot intelligence feed-list|feed-presets|feed-discover|feed-add|feed-apply-presets|feed-update|feed-remove`), and opt-in MCP `parcelot_config_actions`.
- Optional security-news feeds via `PARCELOT_INTEL_NEWS_FEEDS` (JSON map of up to 16 lowercase slugs to public HTTPS RSS/Atom URLs). Feeds are copied to the instance, refresh hourly, and match packages only through explicit CVE/GHSA IDs found in entry titles, categories, or summaries; linked articles are never fetched. News sources show provenance, freshness, and match impact alongside advisory mirrors.
- `github_checks_permission` API conflict and Integrations guidance when a GitHub App installation lacks Checks write access; the manifest now requests `checks: write` for new apps. **Recheck access** reconciles stored installation permissions after the owner approves the GitHub update.
- Expanded GitHub App manifest and permission guidance: write access to `checks`, `contents`, `issues`, `pull_requests`, and `statuses`; read-only access to `actions`, `administration`, `attestations`, `deployments`, `environments`, `metadata`, `packages`, `repository_advisories`, `secret_scanning_alerts`, `security_events`, `vulnerability_alerts`, organization `members`/`organization_administration`; and future-ready webhook events (`check_run`, `workflow_run`, `release`, `pull_request_review`, `pull_request_review_comment`, `deployment_status`, `repository_advisory`, `dependabot_alert`, `code_scanning_alert`, `secret_scanning_alert`, `registry_package`).

### Changed
- Board visual regression tests use deterministic API fixtures so upstream advisory updates do not shift review baselines; runtime verification runs on privileged nightly/tag/manual CI, and the test NVD fixture matches real `startIndex`/`totalResults` coverage semantics.
- Job lease heartbeats use a lease-scaled request timeout (5–15s) and the scan-worker API client allows 60s for claim, completion, and streamed transfers so brief control-plane database contention does not abort valid work.
- NVD window syncs page up to 500,000 CVEs (matching the parser bound) and fail closed if `totalResults` is not reached; incomplete windows no longer replace a complete mirror.

### Fixed
- GitHub advisory CWE fields decode both GitHub API objects (`{cwe_id, name}`) and plain identifier lists, so GHSA syncs persist weakness classification instead of failing on API-shaped data.
- Concurrent dependency manifest imports no longer deadlock on `dependency_packages` upserts: staged packages merge in deterministic `purl` order.
- Grouped post-scan PR reconciliation treats `manifest_not_directly_patchable` results (for example packages with no safe fixed version) as counted skips instead of noisy `post-scan automation reported errors` warnings.
- NVD pagination validates `startIndex` and result counts, GitHub advisory pagination fails instead of silently accepting a rate-limit-truncated mirror, and evidence URLs reject embedded credentials.
- The duplicate `T-43` ledger entry from the intelligence follow-up was renamed to `T-44`.

## v2.2.0 (2026-12-28)

### Added
- Per-project GitHub automation policies now support independent `pr_min_severity` and `issue_min_severity` thresholds plus `fix_suggestions_enabled` (migration `0065`). Auto-opened fix PRs and tracking issues include deterministic upgrade versions, lockfile regeneration commands, and verification notes.
- Custom Parcelot console controls for selects, dates, switches, file inputs, confirmation dialogs, and checkboxes; no native browser select, date, confirm, or visible file control remains in the web app.
- Optional `go-version` setup in the composite action for Go standard-library scanning.

### Changed
- `/dependencies` uses compact ecosystem chips, visible quick facets, and denser package rows with health and version spread; `/jobs` uses compact summary tiles, a tighter timeline, and a selected-job facts strip.
- Automation policy UI and API expose separate PR/issue rules, disclosure, KEV-only, grouping, labels, and fix-suggestion controls; generated API types, CLI docs, and MCP surface docs refreshed.
- GitHub CI scan workflow migrated from the retired earlier brand naming/action to Parcelot with the pinned Parcelot action and artifact paths.

### Fixed
- Lockfile regeneration hints now pick the correct npm, pnpm, yarn, or bun lockfile sibling when the dependency source is a manifest path.

## v2.1.2 (2026-12-27)

### Changed
- Added the shared configuration and settings contract plus the v2.2 roadmap workstream (CFG-01..CFG-05): every non-bootstrap runtime setting can be managed from Settings, the `parcelot` CLI and MCP, with persisted overrides taking precedence over ENV and synchronizing back into the managed ENV file. Documentation only; runtime implementation remains planned.

## v2.1.1 (2026-12-27)

### Fixed
- Built-in quick scans now keep HTTP/2 enabled through the egress-guarded HTTP transport. Google's OSV API replies with HTTP/2 frames even when a wrapped client offers HTTP/1.1, which broke daily automation quick scans with `malformed HTTP response`; the wrapped transport now sets `ForceAttemptHTTP2` and a regression test covers it.

## v2.1.0 (2026-12-26)

### Added
- Parcelot v2.1 integration: merged PRs #82 (CI contract), #83 (core
  foundations rewrite) and #84 (GitHub App and webhooks rewrite) onto one branch
  with this branch's offline egress guard, streaming CSV, lock-free auth,
  single-query counts, tightened CSP, board/autonomy/cluster/airgap routes, and
  a 54-tool MCP server (47 read-only + 7 opt-in write).
- "Fix this week" ranked list from exploited-in-the-wild, reachable and fixable
  findings with one safe action and rank reason: `GET /api/v1/board/fix-this-week`,
  Overview card, `parcelot fix-week`, and MCP `parcelot_get_fix_this_week`.
- Honest external freshness evidence: per-source last successful sync and
  staleness in Settings -> Autonomy & boundaries and Intelligence source cards
  (intelligence mirrors, OSV, endoflife.date, OpenSSF Scorecard, package
  registries, Renovate image, forges, and notifications).
- Scheduled cluster workload agent `parcelot cluster-sync` discovers running
  Kubernetes pod images/digests from the API server or in-cluster service
  account and pushes bounded snapshots to `/api/v1/deployments/cluster-sync`;
  runtime KEV summary reports last sync and source.
- Split Intelligence, Updates, and Project detail routes into focused
  controller/tab components; lightweight Board package payload; lockfile parity
  matrix and verification against osv-scanner
  (`docs/development/lockfile-parity.md`, `scripts/verify-lockfile-parity`);
  reusable large-portfolio seeder `scripts/perf-seed`.
- Security hardening: SCIM deactivation revokes API tokens and blocks password,
  SAML and OIDC login; deactivated accounts are rejected by session/token auth;
  SSO/SAML redirect targets reject protocol-relative and backslash URLs; agent
  task cancellation wins over late worker completion; accelerated the shared
  portfolio query by replacing per-finding automation subqueries with the
  indexed open-automation lookup; the Board package query now aggregates from
  findings, pages with a bounded top-N sort and resolves exposure, open
  automation and advisory detail only for visible rows; the portfolio
  ecosystem report groups package rows once instead of sorting distinct
  tuples.
- Reachability evidence is enabled by default in `parcelot ci scan` (Go AST,
  JS/Python imports, and optional govulncheck), so CI findings and "Fix this
  week" carry truthful `reachable`/`imported`/`unreachable`/`unknown` state.
  A server-side quick scan that re-evaluates an uploaded CI project keeps prior
  reachability for the same package/advisory/source instead of dropping it to
  unknown. "Fix this week" only offers the queue-fix action when the project has
  a repository snapshot and otherwise links to the findings with an explicit
  snapshot note instead of a dead 409 button; the quick start now loads
  `.env` through `just` and uses the documented development password.

- Live Autonomy & External Dependency Map across every surface: secret-free
  `GET /api/v1/system/autonomy`, Settings -> Autonomy & boundaries tab,
  `parcelot autonomy [--json]` CLI command, read-only MCP tool
  `parcelot_get_autonomy_status` (now 53 tools total, 46 read-only), and
  `docs/architecture/external-dependencies.md`.
- Migration `0061_performance_indexes.sql` adding 8 composite, partial, and
  covering indexes for findings, packages, intelligence matches, assessments,
  automation items, jobs, and snapshots.
- Batched `GET /api/v1/board/bootstrap?trend_days=30` endpoint executing all 8
  Overview reads concurrently with `Server-Timing: app;dur=<ms>` headers.
- Board Shared-risk 4th lens, inline `/` Spotlight filter without treemap
  reflow, and "Preview after plan" what-if simulator toggle.
- Command Palette live vulnerable package and CVE/GHSA search, Autonomy and
  Documentation routes, quick actions (triage deck, copy CLI scan command,
  capture posture snapshot, toggle sidebar rail), and persisted recent jumps.
- Dependencies version consolidation parcel with highest clean target, lagging
  repository count, and ecosystem-specific copyable upgrade command.
- Triage Deck progress parcel bar (decided/skipped/remaining counts) and
  `Z` undo-last-skip shortcut (`?triage=1` direct link support).
- Playwright coverage in `apps/web/e2e/autonomy-and-board.spec.ts` and the
  Phase 17 continuation roadmap (`T-36`..`T-43`).
- Phase 17 sovereign controls and persisted workflows: `PARCELOT_OFFLINE_MODE`
  hard egress guard across all 7 binaries and HTTP clients;
  `POST /api/v1/intelligence/osv-mirror/bootstrap`; admin
  `POST /api/v1/airgap/export` and multipart `POST /api/v1/airgap/import`
  (Ed25519 signature + digest verification before upsert); migration `0062`
  per-user Board plans with `GET/PUT/DELETE /api/v1/board/plan` and
  `POST /api/v1/updates/portfolio/consolidate`; migration `0063` cluster
  workload sync (`POST /api/v1/deployments/cluster-sync`) with
  `/api/v1/deployments/cluster-workloads` and `runtime_kev` in board
  bootstrap; private registry/EOL mirror override env vars and
  `block_install_scripts` / `--block-install-scripts` supply-chain gates.
- Phase 17 console craft: modular CSS under `apps/web/src/styles/`, interactive
  SVG autonomy boundary diagram with offline/bootstrap/airgap controls, Board
  plan reconciliation, Dependencies consolidation sweep UI, runtime-live KEV
  card, posture time-travel comparison slider, global `?` shortcut sheet,
  persistent Triage Deck with inline VEX and risk acceptance actions, client
  ETag conditional cache, refreshed `/welcome` screenshots, 8 Phase 17 E2E
  tests, and 7 visual regression baselines.
- Phase 17 API efficiency: ETag / `304 Not Modified` on hot JSON GETs,
  single-pass `/intelligence/matches` query with page-only signal aggregation,
  KEV-index lookup and trimmed scan package aggregation in
  `/dependency-packages`, and streamed CSV, SBOM, and new SARIF scan exports.
  Measured `/dependency-packages` p50 14.34 ms (44.6 ms before) and
  `/board/bootstrap` p50 27.48 ms (53.55 ms before) on the seeded local DB.

### Changed
- Optimized backend/DB hot paths: lock-free session/token auth in
  `accounts.go`, single-query `Store.Counts`, 5m read-first posture-trend
  cache, scoped CTEs and concurrent queries in `reports.go`, `findings.go`,
  and `dependency_index.go` (embedded `versions_json`).
- Parallelized `ciscan` OSV client (`osvBatchWorkers=4`, `osvFetchWorkers=12`)
  and 4-worker file/secret/misconfig scanner (`juice-shop --offline`: 23.39 s
  -> 0.83 s, `-96.4%`).
- Switched Overview to single `/board/bootstrap` request with TanStack Query
  cache seeding (317.26 ms / 8 requests -> 53.55 ms / 1 request, `-83.1%`),
  lazy-chunked `/docs` (`286.16 KB` -> `22.17 KB`, `-92.3%`), split
  `vendor-react` / `vendor-query` chunks, dropped legacy `.woff` IBM Plex Mono
  files (`39.51 KB` -> `0 B`), and added hover/focus route chunk preloading.
- Tightened CSP (`font-src 'self' data:;`), removed dead `boneyard-js`, fixed
  N+1 `EffectiveProjectPermission` loop in `visibleRedactedJobs`, consolidated
  `apiErrorMessage`, and bounded parallel Go builds in `justfile`.

### Fixed
- Set `TMPDIR=$PWD/.cache/tmp` in `justfile` and `scripts/verify` to avoid
  `/tmp` tmpfs quota failures.
- Fixed doubled regexes in `apps/web/src/lib/sentry.ts` and
  `internal/telemetry/sentry.go`, fallback user initial `"H"` -> `"P"`, and
  3 `oxlint` warnings in `apps/web/public/welcome.js`.
- Fixed `cmd/parcelot/autonomy.go` ignoring `--url`, `--token`, and `--profile`
  flags.
- Fixed `FirstRunFlow` targeting an unscanned repository without snapshot or
  upload evidence when clicking "Quick OSV Scan again".
- Fixed a pre-existing unclosed block comment in `apps/web/src/index.css`
  (`/* Quantitative Meters {`) that hid 227 lines of styles (`.facet-chip`,
  `.spectrum-*`, `.projects-toolbar`) and fixed invisible `<Severity>` badges
  on the inverted Triage Deck card.
- Fixed paper-theme contrast on `.attention` and `.pn-setnav .pn-n` count
  badges, trapped focus for closed nested `<details>` content in `SlideDrawer`,
  unified Playwright defaults to deterministic seeded credentials, removed all
  conditional `test.skip` branches, and made `scripts/e2e-seed` idempotent on
  rerun with deterministic OSV fixture routing.

## v2.0.1 (2026-12-24)

### Changed
- Overhauled `README.md` with monochrome Parcelot badges, quick navigation,
  updated v2.0.1 capabilities, provider matrix, install/deployment sections,
  and four branded UI showcase graphics plus a seven-binary architecture
  diagram under `apps/web/public/showcase/`.
- Recaptured live `v2.0.1` screenshots from an isolated seeded database into
  `apps/web/public/screens/` (`board`, `project`, `scan`, `vulnerabilities`,
  `dependencies`) and expanded the `/welcome` screenshot gallery to 5 tabs.
- Updated `parcelot-api` to serve `/showcase` static assets and taught the
  offline `/docs` markdown renderer (`apps/web/src/lib/docs.ts`) to display
  same-origin showcase figures safely under the strict CSP.
- Upgraded open-source community files (`SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, new `SUPPORT.md`, and `.github/` issue/PR templates)
  and updated stale docs across `docs/architecture/`, `docs/operations/`,
  `docs/development/`, `docs/product/`, and `docs/research/`.
- Rewrote `CODE_OF_CONDUCT.md`, ADR 0001, architecture trade-off notes, and
  agent notes as Parcelot-owned text without third-party attribution or
  fork-origin references.
- Removed stale pre-release material (`docs/archive/`, `docs/brand/prototype/`,
  and `TODO.md`), fixed the remaining rebrand wording on `/welcome` and in
  `docs/architecture/agent-worker.md`, and bumped build/Helm/Compose/Docker
  version pins to `2.0.1`.

### Fixed
- RubyGems upgrade-confidence release age now prefers `created_at` over
  `built_at`, avoiding reproducible-build epoch dates (`1980-01-02`) appearing
  as "released 47 years ago" on gems such as `nokogiri` and `rack`.

## v2.0.0 (2026-12-24)

### Added
- Production queue context: deployment environments extracted from Compose and
  Kubernetes configuration now project onto findings and package groups
  (`environments` + `production`), so the Vulnerabilities API and UI can filter
  by production/staging/development/unknown and sort production first.
- Complete Parcelot identity across docs, UI copy, OpenAPI descriptions,
  CLI/MCP metadata, source paths, binaries, containers, Helm, systemd, cookies,
  tokens, headers, metrics, contracts and deployment guidance. All identifiers
  and defaults now use Parcelot names; the earlier brand is retired except in
  immutable historical migration SQL. Migration `0060` updates existing database
  defaults and stored contract identifiers.
- Upgrade confidence facts: `GET /api/v1/upgrade-confidence` returns semver
  distance, cached public-registry target release age (fetched boundedly on
  miss) and same-upgrade PR/merge evidence from other tracked repositories,
  with unknown values shown explicitly. The repository board inspector and
  Updates inbox candidate list display these facts without an invented score.
- Confidence-facts follow-up: release-age lookups now cover Pub (`pub.dev`
  `versions[].published`) and Maven Central (Search Maven timestamps) alongside
  the other registries, with fake-transport tests and live endpoint checks.
  Playwright `confidence-facts.spec.ts` verifies ConfidenceFacts on the board
  inspector and Updates inbox at 1440/390 in ink/paper, including explicit
  unknown-release and no-merged/PR-opened wording.
- Incremental monorepo scans: `parcelot ci scan --incremental prior.json`
  records per-file SHA-256 digests in reports and reuses prior packages and
  parser warnings for unchanged dependency files/workspaces, rescans changed
  workspaces, and proves identical normalized results to a full scan on the
  pinned real-world corpus before and after a lockfile change. Parser-corpus CI workflow run 51646525007 is green on d26e524 and the integrated T-26 commits.
- Where it runs: Docker Compose and Kubernetes configuration files are parsed
  during inventory into deployments and environments (production, staging,
  development, unknown) and linked to resolved registry image digests by
  digest or repository:tag. `GET /api/v1/deployments` lists production first,
  and registry image rows show their environments and workloads with
  production-linked digests first.
- Ownership: Parcelot reads repository CODEOWNERS files during inventory,
  resolves an owner for every finding (falling back to the repository owner),
  shows it in the findings and scan tables, and lets notification rules route
  scan and alert events by owner.
- Missing UI controls now have confirm, pending, success and honest error
  states: publish a policy gate from the project verdict card, disable a scan
  worker from Jobs fleet, capture a posture snapshot from the overview trends
  card, and save/enable/disable project scan schedules.
- Lockfile regeneration now opens draft pull requests and is proven end to
  end against real fixture git repositories and a fixture forge for Bundler,
  Composer, NuGet and Pub; manager failures leave no PR and forge rejection
  fails without a merged branch.
- Lockfile regeneration now covers Bundler (`bundle lock --update`),
  Composer (`composer update --with-dependencies --no-install --no-scripts`),
  NuGet (`dotnet restore --force-evaluate`) and Pub (`dart pub upgrade`),
  with Gemfile, composer.json, pubspec.yaml and .csproj patchers and .csproj
  discovery for packages.lock.json, run only in the isolated update worker.
- Settings, Integrations, Notifications and Jobs now share a left
  sub-navigation: Integrations sections, Notification sections, Jobs queue and
  telemetry lanes, and the existing Settings navigation, with the old tab
  strips and stat row gone and all API-backed actions retained.
- Updates and Agents now open on approval inboxes. Proposed update requests
  and proposed agent tasks appear as parcels with diffs, risk wording, proposal
  steps and approve/reject actions; Planning, Workers, History and Tasks keep
  their existing API-backed flows.
- Intelligence now leads with what is exploited: when no feed is synced the
  getting-started feed grid is the whole page, with the first idle feed as the
  coral next action; once feeds are synced the Exploited & matched tab defaults
  to KEV when exploited matches exist and source cards live under Sources &
  mirrors.
- Scan detail now tells the story of what ran: a live-number headline and
  four steps for what was read, what could not be read, what was found and
  what changed since the previous scan, while keeping the findings, packages,
  new/resolved evidence views, SBOM downloads and raw artifacts card.
- Bitbucket Cloud/Data Center and Azure DevOps connections now support
  automated writes: fix pull requests (branch creation, file commits, PR
  create/update/close, comments, branch deletion) and commit status / policy
  gate publishing (as commit statuses). Bitbucket Cloud also supports tracking
  issues; hosts without an issue tracker (Bitbucket Data Center, Azure DevOps)
  return `409 provider_write_unsupported` for issue writes.
- Projects tiles now carry a wider 160x100 thumb of each repository's own
  map with 2px parcel gaps and the coral block for its best next upgrade, plus
  end-to-end coverage for the tile grid, filters, search and keyboard focus.
- Project detail now leads with the repository's own zoomed board beside
  the latest scan verdict (status, branch, coverage, critical/high counts and
  policy). Tabs are Fixes, Packages, Scans, Automation and Settings; Fixes
  lists vulnerable packages with severity and fix links, Packages holds
  normalized dependencies and scan input files, and scan history plus
  inventory sync metadata live in their own tabs.
- The Dependencies page now groups the index by package identity. Ecosystem
  blocks act as the filter, each row shows the package's versions as segments
  sized by the repositories using them (with advisories in brackets), and a
  single search field plus a Filters menu replaces the old toolbar. Opening a
  package lists every version with its repositories and advisories. The new
  `GET /api/v1/dependency-packages` endpoint serves the grouped view with live
  package, sprawl and ecosystem counts.
- The Vulnerabilities page now leads with one filter bar instead of seven
  dropdowns: search, severity toggles, a Filters menu (ecosystem, dependency
  scope, reachability, repository, intelligence source, PR status, sort, quick
  toggles, saved triage presets and keyboard help) and removable active-filter
  chips. The table starts above the fold at 1440x900 and the layout collapses
  to a bottom sheet at 390px, with the One at a time deck unchanged.
- The public site now shows an interactive gallery of real screenshots captured
  from the seeded database (overview board, project detail, scan evidence) with
  keyboard tabs and a lightbox preview, and its scripts load from external
  `welcome.js` so the control-plane CSP allows the knight, plan, file lookup and
  offline interactions. `/docs` is a public offline-searchable documentation
  browser over the repository markdown with category navigation, article table
  of contents, previous/next links, theme toggle and `/` search focus.
- `scripts/check-version` runs inside `scripts/verify` and fails when the build
  version, README schema ceiling, production Compose tags or Node runtime pin
  drift across buildinfo, the web package, Dockerfile, Helm chart, workflows
  and migrations. Docker builds now use Node 24, matching CI and the README.
- The overview first-run flow is now a live four-step guide (connect a
  provider, choose repositories, first scan, sync feeds) beside the calm
  knight. Each step checks itself off from real state, and Quick OSV Scan is
  the default first scan with no worker required, including repositories that
  only have an uploaded dependency scan.
- A `v*` release workflow publishes Linux/macOS `amd64`/`arm64` binary
  archives containing the CLI, API, scan/update/agent workers, sandbox helper
  and MCP server, plus `SHA256SUMS`, `install.sh` and a keyless Sigstore
  signature. The composite Action downloads and checksum-verifies the release
  binary, and the README documents the clean-machine install command.
- A `v*` release workflow publishes multi-arch (`amd64`/`arm64`) GHCR images
  for the API, scan worker, update worker and agent worker with SBOM and
  provenance. Helm and production Compose default to those published images, so
  installs need no local source build (`PARCELOT_VERSION` overrides the tag).
- Added nightly and release-tag runtime verification workflow; sandbox
  probes now fail the run if any probe is skipped.
- PARCELOT is now **Parcelot**: new name, knight mark, palette, type, navigation and
  sign-in. Dark is the default theme. Technical identifiers are unchanged.
- The overview is now the board: a zoomable map of every vulnerable package. Shade it
  by severity, upgrade size or where it runs, collect upgrades on a plan, then open
  them as pull requests or lockfile updates. It replaces the Priority fixes list.
- The sidebar closes to icons (button or Ctrl/Cmd+B) and remembers the choice.
- Agent documentation rebuilt around one task queue; old plans are in `docs/archive/`.

### Changed
- Dead stylesheet rules from the old look (`posture-*`, `onboarding-*`,
  `sev-dot`, `facet-strip`, unused `pn-*` utilities) are removed, `brand.css`
  is merged into `index.css` in the same cascade order, and facet-chip
  accessible names carry their count separator; no live selector was removed.
- `internal/api/handlers_automation.go` (2,945 lines) is split by concern into
  eight `handlers_automation_*.go` files, largest 503 lines, with no behaviour
  change.

### Fixed
- Accessibility pass: axe checks now run in the e2e suite across every
  authenticated route plus `/welcome` and `/docs` at 1440/390 with zero
  serious or critical violations. SlideDrawer and the command palette trap
  and restore focus, accessible names match visible labels, contrast and
  landmarks are fixed, scrollable docs regions are keyboard focusable and
  keyboard-only navigation is covered.
- CI uploads from a non-default branch or detached tag now return a posture
  explanation, print why the scan did not count (and how to fix it) in the CLI
  and Markdown summary, and show "Latest scan is from branch X; posture follows
  Y" on the project page.
- The real-world parser corpus (`scripts/verify-parser-corpus`, weekly CI) now
  checks commit-pinned, SHA-256-verified lockfiles across all nine package
  ecosystems. Yarn Classic `@npm:` aliases resolve the real package, NuGet
  `packages.lock.json` accepts the standard `resolved` field across multiple
  target frameworks, and Maven resolves parent properties,
  `dependencyManagement` and multi-module POMs together.
- Corrupt or unreadable dependency files now carry structured coverage in
  `parcelot.ciscan.v1` and CI uploads; an incomplete lockfile fails the gate (unless
  `allow_incomplete: true` in `.parcelot.yml`) and is shown as incomplete instead of
  clean on the board, project detail, project tiles and scan detail (migration `0056`).
- Multi-platform `Gemfile.lock` files were discarded, hiding every RubyGems finding.
- Dart/Pub packages were never checked against OSV.
- `/vulnerabilities` crashed on a cold load. `react/rules-of-hooks` now runs in lint.
- SAML providers now appear on the sign-in page.
- The dependency index accepts NuGet, Pub, Docker, GitHub Actions and Terraform.

## v1.0.0 (2026-12-15)

Phases 8-10 shipped on database migrations `0047`..`0052` (schema
`0001`..`0052`, 52 migrations), building on the `0.3.0`/`v0.4.0` Phase 7 line
below. The `parcelot.scan.v1` control plane stays offline/bounded: all new
execution runs in the isolated external workers or opt-in lanes noted below.

### Phase 8 (`v0.5.0`) - 1-click green fixes, PR gating, event alerts (`0047`, `0048`)

- **Event alerts & 8 notification payload modes** (`0047_event_alerts_and_pr_gating.sql`):
  `generic`, `slack`, `email`, `pagerduty`, `discord`, `teams`, `linear`, `jira`
  destinations with shared SSRF/retry/evidence rules; alert sweeps via
  `POST /api/v1/notifications/evaluate-alerts` cover KEV matches,
  `intel.malicious_detected`, expiring risk acceptances, SLA breaches, and
  `digest.summary`, deduplicated by deterministic `dedup_key`. See
  `docs/integrations/notifications.md`.
- **Native PR gating**: `POST /api/v1/projects/:id/policy/publish-gate` publishes
  the Org Policy verdict as a native GitHub Check Run (GitLab/Gitea/Forgejo as
  commit status + comment via `CheckRunWriter`); `.../automation/commit-status`
  publishes commit statuses. Gate text honors `effectiveDisclosure` (no advisory
  detail under confidential disclosure).
- **MIT `lockfile-regen` worker** (`0048_lockfile_regen_worker.sql`,
  `internal/updateworker/lockfile_regen.go`): sandboxed `npm`/`pnpm`/`yarn`/
  `bun`/`go`/`cargo`/`uv` regeneration (scripts disabled) producing installable
  fix PRs for lockfile-pinned ecosystems, queued via
  `POST /api/v1/projects/:id/updates/security-fix`. `AllowApply=false` remains
  the default; streamed archive spooling and scan-worker engine version probe
  caching landed alongside.

### Phase 9 (`v0.6.0`) - reachability, supply-chain signals, image scans (`0049`, `0050`)

- **Reachability analysis** (`0049_reachability_and_supply_chain_signals.sql`):
  `govulncheck` call-graph evidence plus Go/JS/Python AST import analysis in
  `parcelot ci scan` (`internal/ciscan/reachability.go`); findings carry
  `reachability`/`reachability_source` (`reachable`/`imported`/`unreachable`/
  `unknown`), filterable via `?reachability=` on the API and MCP portfolio tools.
- **Supply-chain signals** (`0049`, `internal/supplychain`): EOL runtime tracking
  (`warn_eol_runtimes`/`block_eol_runtimes` org policy, `endoflife.date`-derived),
  npm/PyPI install-script and typosquat-suspect signals, and opt-in OpenSSF
  Scorecard (`POST /api/v1/projects/:id/supply-chain-signals/refresh` with
  `include_scorecard=true`; ADR 0003 superseded for this lane only).
- **Digest-pinned container image scanning** (`0050_container_image_scans.sql`):
  `registry_image_digests` records every resolved `sha256:` digest; scan workers
  run Trivy/Grype/Syft over `TargetContainerImage` — offline `oci-archive:` or
  `controlled-egress` remote digest pulls (`/connections/registries/:id/{resolve,scan,images}`).

### Phase 10 (`v1.0.0`) - enterprise hardening & scale-out (`0051`, `0052`)

- **SAML 2.0 SP** (`0051_saml_scim_and_siem.sql`): `/api/v1/auth/saml/:slug/{metadata,start,acs}`
  with the `parcelot_saml_state` cookie, single-use auth states, Strict DOM signature
  verification, JIT provisioning, and group-to-team mapping.
- **SCIM 2.0 provisioning** (`0051`): `/api/v1/scim/v2/{Users,Groups}` CRUD with
  per-org `parcelot_scim_` bearer tokens (hashed at rest, revocable).
- **SIEM audit streaming** (`0051`): admin-managed sinks (`webhook`, `syslog_tls`,
  `otlp_logs`) with durable cursors, delivery evidence, and on-demand flush
  (`POST /api/v1/siem/sinks/:id/flush`).
- **Posture trends & executive reporting** (`0052_posture_history_airgap_helm.sql`):
  `org_posture_snapshots` with `GET /api/v1/reports/{trends,executive}` and
  on-demand snapshot capture.
- **Signed air-gap bundles**: `parcelot airgap keygen|export|verify|import`
  (`internal/airgap`) packs, Ed25519-signs, verifies, and imports offline bundles.
- **Production Helm chart**: `deployments/helm/parcelot/` (chart/app `1.0.0`) alongside
  hardened Compose and systemd deployment.
- **Web console**: lazy route chunks and query tuning carried through the v1.0.0
  console; version stamped `1.0.0` across `internal/buildinfo`, the API image,
  OpenAPI (`info.version`), and `apps/web/package.json`.

## v2.3.0 (2026-12-29)

### Added

- Scoped intelligence matching with streaming imports: mirror syncs stream
  records in bounded batches, rebuild matches per source, and no longer load
  whole feeds into memory; OSV findings deduplicate by alias with full
  pagination (NVD 119-day window paging, GHSA newest-1,000 reviewed slice).
- Streaming local OSV mirror (`migrations/0043_osv_mirror.sql`,
  `internal/osvmirror`): per-ecosystem `all.zip` refresh over HTTP range
  requests with incremental `modified_id.csv` sync, gated by
  `PARCELOT_OSV_MIRROR_ECOSYSTEMS` (empty disables), status at
  `GET /api/v1/intelligence/osv-mirror`, and quick-scan matching against the
  local mirror. See `docs/architecture/vulnerability-intelligence.md` and
  `docs/operations/performance.md`.
- New ecosystem parsers under `parcelot-dependency-parser/5`: GitHub Actions
  workflows, NuGet (`packages.lock.json`, `packages.config`,
  `Directory.Packages.props`, `*.csproj`/`*.fsproj`/`*.vbproj`/`*.nuspec`),
  Dart/Pub (`pubspec.lock`, `pubspec.yaml`), Terraform lock
  (`.terraform.lock.hcl`), and Dockerfile/Compose image references; yarn and
  Cargo lockfile scope derived from the lockfile dependency graph.
- NTIA minimum-element and CRA enrichment on CycloneDX 1.6 / SPDX 2.3 SBOM
  export; `internal/buildinfo` dynamic version stamping (ldflags
  `Version`/`Commit`/`BuildTime` with VCS fallback) recorded in SBOM
  creators and `/api/v1/meta`.
- Multi-forge connections and writes (`migrations/0045_connections_and_forge_writes.sql`):
  GitHub PAT, Bitbucket Cloud/Data Center, Azure DevOps, generic git, and
  OCI v2 registry connections with digest resolution and container-image
  scan queueing (`internal/provider/oci.go`, `handlers_registries.go`);
  multi-forge `WriteClient` - GitHub/GitLab/Gitea/Forgejo change requests,
  issues, comments, and commit statuses. See
  `docs/integrations/providers.md`.
- OIDC PKCE SSO (`migrations/0046_sso_and_org_policies.sql`,
  `handlers_sso.go`): per-org providers (Keycloak/Okta/Authentik/Entra
  ID/Google), JIT provisioning, group-claim-to-team mapping, single-use
  auth state, session inventory with per-session and revoke-all.
- Central Org Policy Engine (`internal/policy`, `handlers_policies.go`):
  license allow/deny lists, unknown-license warnings, malicious blocking,
  unpinned GitHub Actions and floating-image warnings, per-severity SLA
  days, `fail_on_severity`; verdicts persisted per project evaluation.
- Audit events API (`handlers_audit.go`): org-scoped JSON page plus CSV
  export with action/user/subject/text/time filters, admin/owner only;
  `parcelot_list_audit_events` MCP tool. Compliance report profiles `cra`,
  `nis2`, `soc2`, `iso27001`, `ntia` (`handlers_reports.go`).
- Production fleet operations: production Compose overlay, systemd units
  (`deployments/systemd/`), per-binary Dockerfiles
  (`api`/`scan-worker`/`update-worker`/`agent-worker`/`ci`), worker
  Compose profiles (`scan-worker`/`update-worker`/`agent-worker`).
- Opt-in Sentry telemetry (`SENTRY_DSN`, `PARCELOT_SENTRY_CONNECT_ORIGIN`,
  `internal/telemetry/sentry.go`): envelope delivery for API panics/errors;
  unset means disabled.
- MCP server grows to 52 tools (45 read-only + 7 opt-in write):
  `parcelot_list_audit_events`, `parcelot_list_portfolio_findings`,
  `parcelot_list_portfolio_advisories`, `parcelot_list_automation_items`,
  `parcelot_list_intelligence_items`, `parcelot_quick_scan_project`,
  `parcelot_open_security_pr`, `parcelot_open_security_issue`. See
  `docs/integrations/mcp.md`.
- Wave 4-5 (in progress): layered `paper`/`ink` UI craft completion -
  `Field`/`FormGrid`/`CheckRow`/`Disclosure`/`Subpanel` form primitives,
  `SlideDrawer` inspectors, telemetry kit additions
  (`FleetCapacityMeter`, `ScanCadenceChart`, `LicenseBreakdownBar`) - and
  the Wave 4B documentation overhaul (new `providers`, `workers`,
  `enterprise`, `performance` guides; roadmap Phases 7-10).

### Changed

- Job queue wakeup: PostgreSQL `LISTEN`/`NOTIFY` (`parcelot_jobs` channel)
  replaces poll-only claiming, with the existing poll interval as fallback
  (`internal/store/jobs.go`, `internal/jobs/runner.go`); scheduler and job
  leases are fenced so only the lease holder executes singleton work.
- Repository identity is scoped: push inventory targets the exact immutable
  pushed commit, unknown-project pushes carry a validated inventory target,
  and default-branch-only posture filtering (`0042`) keeps PR/topic-branch
  scans out of portfolio rollups.
- Webhook replay is atomic: admin replay (`handlers_webhook_admin.go`)
  re-delivers a verified delivery idempotently; brokered credential
  grants retry with revocation on lease loss.
- SBOM export now stamps `buildinfo` version/commit and emits NTIA/CRA
  fields; previously exported documents remain byte-identical per evidence.

### Security

- SSO secrets (OIDC client secrets, provider connection secrets, registry
  credentials) are AES-256-GCM sealed at rest (`PARCELOT_SECRET_KEY`, exactly
  32 bytes); public OIDC provider listing exposes slug/display name only.
- Dual-control risk acceptances: requester cannot approve; admin approval
  materializes OpenVEX assessments atomically with expiry (`0025`).
- Org policy evaluation is deterministic and revision-stamped; policy
  writes are admin-only and audited.
- Notification destinations keep the SSRF policy (HTTPS-only remote,
  metadata-address refusal before and after DNS, no redirects) for Slack,
  signed generic webhook, and SMTP email modes.

### Performance

- Bulk `COPY` dependency ingestion replaces row-by-row inserts on the
  inventory/manifest path; composite indexes (`0039_large_data_indexes.sql`)
  back portfolio findings/advisories and intelligence matching.
- Streaming OSV mirror sync bounds memory on multi-hundred-MB `all.zip`
  exports (range-read archive entries, no scratch disk).
- HTTP gzip for responses >= 1 KiB and one-year `immutable` caching for
  fingerprinted `/assets/*` (`internal/api/middleware.go`); frontend
  adaptive polling is documented in `docs/operations/performance.md`.

## [0.3.0] - 2026-12-08

### Added

- Queue cleanup automation (`maintenance.cleanup` job and `POST /api/v1/jobs/cleanup`) plus a "Clean completed" button on the Jobs page: prunes completed fast-turnover jobs, old failed jobs, terminal webhook deliveries, and aged merged/closed GitHub automation items in bounded batches while preserving `queued`, `running`, recent `failed`, and `open` records.
- Single-PR cross-ecosystem automation policy mode (`grouping: all`) across the API, CLI (`parcelot automation apply-policy --grouping all`), and UI, plus a live automation posture summary and quick link inside the Integrations GitHub App card.

- Dependency scope for `yarn.lock` and `Cargo.lock`, which record none: PARCELOT derives it from the lockfile's dependency graph and the `package.json` or `Cargo.toml` files that declare its roots, so dev-only yarn packages stop counting as runtime and Cargo packages get `runtime`, `build`, or `development` instead of `unknown`. Applies to CI and quick scans. See `docs/architecture/scan-findings.md`.
- Dependency exposure on portfolio findings: every finding reports its scan package's `dependency_groups` and an `exposure` of `runtime` (including optional and peer), `development` (dev, test, or build only), or `unknown`. `/findings`, `/findings/packages`, and `/findings/advisories` take an `exposure` filter and count each class in their summaries; the CSV export and MCP portfolio tools carry it; the vulnerabilities page gets a dependency-scope select and a "dev only" tag. See `docs/architecture/scan-findings.md`.
- Severity provenance (`migrations/0041_finding_severity_source.sql`): every CI-ingest and quick-scan finding records whether its severity came from the advisory, CVSS, affected-package data, an alias, an informational notice, or a PARCELOT estimate from the RustSec category. Unrated RustSec advisories now get a `MEDIUM`/`HIGH` estimate (never `CRITICAL`) instead of `UNKNOWN`, and alias deduplication prefers an upstream rating over an estimate. `severity_source` is exposed on scan and portfolio findings, and the UI marks estimates with "est.". See `docs/architecture/scan-findings.md`.
- Confidential disclosure for GitHub security automation (`migrations/0040_automation_disclosure.sql`). The automation policy's `disclosure` (`auto`, `confidential`, `public`; default `auto`) decides how much vulnerability detail PARCELOT writes to GitHub. `auto` is confidential for public repositories: fix PRs read as dependency bumps on `parcelot/deps/` branches with no advisory IDs, severities, KEV or EPSS signals, or security labels; PARCELOT opens no tracking issues (`409 disclosure_confidential`); and on the next sync or reconcile PARCELOT rewrites what it wrote before: issues get a neutral note and are closed, PRs (open, closed, or merged) get neutral titles and bodies, and an open PR on a `parcelot/security/` branch is closed and its branch deleted so reconcile reopens the update on a `parcelot/deps/` branch. A project whose GitHub client cannot be built reports that in the reconcile errors instead of skipping redaction silently. `GET /projects/{id}/automation/policy` returns `effective_disclosure`; `parcelot automation apply-policy --disclosure`. See `docs/integrations/github-automation.md`.
- `parcelot ci` reports the Go standard library (`pkg:golang/stdlib`) for every `go.mod` at the toolchain the build uses (`go env GOVERSION`, never below the module's `go`/`toolchain` minimum), so Go standard-library CVEs surface. Without a Go toolchain on `PATH` it warns instead of guessing from `go.mod`. Security PRs route standard-library fixes to `toolchain_upgrade_required` instead of a `go.mod` bump.
- Portfolio-scale incremental monorepo update planning (`migrations/0034_portfolio_monorepo_updates.sql`): `/projects/:id/workspaces` change detection, scoped `target_paths` materialization & Renovate `includePaths`, `/updates/portfolio/{plan,campaigns}` sweep orchestration, sync zero-wipe safety guards, `parcelot_list_{project_workspaces,portfolio_campaigns}` MCP tools, and `/updates` UI.
- Native GitLab, Gitea, and Forgejo adapters (`migrations/0033_multi_provider_adapters.sql`): PAT/OAuth2 connections, webhook receivers (`/webhooks/{gitlab,gitea,forgejo}`), encrypted secrets, and `/integrations` Studio.
- Native SMTP/STARTTLS/SMTPS email notifications (`migrations/0032_email_notifications.sql`) and non-dev `AllowedOrigins` derivation from `PARCELOT_PUBLIC_URL`.
- Commit-scoped push inventory: push webhooks enqueue inventory for the exact immutable `after` commit, active inventory dedupe is scoped by commit target, and force-push/manual latest-state inventory behavior remains explicit.
- Push-triggered dependency scan automation: independent `scan_on_push` project policy, snapshot-scoped control-plane orchestration jobs, materialization preflight, deterministic scan idempotency, and project UI controls.
- Notification destination URLs (Slack-style URLs are bearer credentials) are AES-GCM encrypted at rest; the `url` column keeps only a redacted scheme/host and pre-existing rows are sealed at API start.
- Scan-event notifications: webhook destinations (signed JSON or Slack-compatible), rules by project, scan type, event and severity floor, deduplicated database-trigger fan-out, SSRF-resistant redirectless delivery with deterministic backoff, append-only attempt evidence, and a Notifications page. See `docs/integrations/notifications.md`.
- Transactional adoption of the manifest-flow pending GitHub connection when the installation webhook arrives, covered by a PostgreSQL-backed `dbtest`.
- Ledger-style operator console using typed card, table, statistic, and state components.
- PARCELOT dependency-torque logo suite in `docs/brand/` and application favicon.
- Public-repository hygiene: README, security policy, CI, Dependabot, and metadata templates.

### Fixed

- GitHub automation read at most 500 findings per project when deciding what to open and what to close, so on a larger project findings past the first 500 looked resolved and could get PRs or issues closed as fixed. Reconcile, sync, PR and issue creation, and `@parcelot ignore` now read every finding of the latest scan.
- PARCELOT-created GitHub labels no longer carry the description "dependency security control plane", which marked them as security labels on public repositories.
- PARCELOT's independent range check now decides OSV `ECOSYSTEM` ranges with each ecosystem's own version ordering (`github.com/google/osv-scalibr/semantic` v0.4.0, the comparators osv-scanner uses), so PyPI, Maven, RubyGems, Packagist and NuGet findings get `confirmed_ecosystem_range` or `not_affected_ecosystem_range` instead of `unaudited_unsupported_range`. Alias deduplication ranks the new verdicts like their SEMVER counterparts.
- pnpm v9 and `bun.lock` dependencies get their real scope. Every transitive package used to be `runtime`, so development-only packages such as vitest's `tinypool` counted as production. Scope now comes from the lockfile graph: each package takes the strongest scope of any path from an importer or workspace, optional peers are not followed, and pnpm's own `packageManagerDependencies` are `build`. Packages that nothing reaches are `unknown`.
- pnpm packages whose names contain an underscore (`string_decoder`, `lodash._reinterpolate`, `2fa_name`) are no longer dropped or truncated by the legacy v5 peer-suffix stripping, which now cuts only at an underscore that directly follows a full version. pnpm v5 keys with a hashed peer suffix (`/name/5.13.0_33fffc35…`) now resolve to their version instead of keeping the hash, which no advisory could match.
- The dependency parser is now `parcelot-dependency-parser/4`, so the next resync re-parses stored manifests and existing inventories pick up the corrected scopes, names and Go `replace` targets.
- CVSS v4 vectors are scored exactly with FIRST's macrovector method (`github.com/pandatix/go-cvss`, the scorer osv-scanner uses) instead of a keyword approximation that, for example, rated `AV:N/AC:H/AT:N/PR:N/UI:A` with high impact CRITICAL (exact: 7.5 HIGH) and ignored threat metrics such as `E:U`.
- `go.mod` `replace` directives are applied: findings name the replacement module and version that is built, and local-directory replacements are reported as warnings instead of matching the original module.
- Quick scans and CI-ingested scans now run PARCELOT's independent OSV range evaluator, so their findings carry real `confirmed_*` / `not_affected_*` / `unaudited_*` verdicts instead of an unconditional `confirmed-osv-batch` label. Quick-scan idempotency keys derive from the job ID, so retried jobs no longer create duplicate scans.
- Quick scans and CI ingests record what actually ran (`control-plane-in-process` / `client-attested`) instead of a sandbox policy they never had. The scan page shows an "Execution" card for them.
- OSV `MAL-*` malicious-package reports are rated `CRITICAL`, with severity source `malicious_package`, instead of falling through to a blank severity.
- Intelligence source names, licences, and attribution now describe the real feeds: the `rustsec`, `govulndb`, and `pypa` mirrors are OSV.dev per-ecosystem exports with per-record licences, `openssf-malicious` is GitHub's malware advisories by default, and `ghsa` is the newest 1,000 reviewed advisories.
- The NVD mirror pages through the whole 119-day `lastModified` window with `startIndex` and NVD rate-limit pacing, instead of keeping only the first 2,000 results. A capped sync is marked `partial` in the source revision.
- "Latest scan" now means the latest default-branch evidence. `scan_evidence` records `commit_sha`, `branch`, and `on_default_branch` (`migrations/0042_scan_evidence_branch.sql`), and every posture rollup filters on it, so pull-request and feature-branch CI uploads no longer replace a project's posture. Reports, the SBOM catalog, and the scans page no longer present 64-hex archive digests as commits.
- `commit_sha` values that are not 40-hex git commits are rejected by push webhooks and CI ingest.
- Automated security PRs no longer edit a manifest whose lockfile PARCELOT cannot regenerate (npm, pnpm, yarn, bun, Cargo, Poetry, uv, PDM, Pipenv, Gradle locks). Those PRs failed frozen installs or left the vulnerable version installed. Such fixes are skipped with the regeneration command and stay in the tracking issue. Go bumps go ahead only when `go.sum` already records the fixed version.
- Before proposing a fix, PARCELOT re-queries OSV for the target version. If the target is itself affected, it moves up to a version fixing those advisories too (up to three rounds) or refuses (`fix_target_affected`, `osv_unavailable`).
- Grouped PRs split a package installed at several majors into one target per major and refuse a single manifest pin that would cross majors (`multiple_installed_majors`).

### Security

- `@parcelot close` / `@parcelot ignore` PR commands check the sender's real repository permission (`write` / `maintain`) through the GitHub collaborator-permission API. `author_association` alone no longer authorizes them.
- `@parcelot ignore` records an OpenVEX `affected` risk acceptance with a 90-day expiry, not a `not_affected` vulnerability claim. Automation stays suppressed until that acceptance expires.

### Fixed (queue & GitHub App efficiency)

- GitHub App handles (`*github.App`) are cached per credential generation on the API server with a shared pooled `http.Transport`, enabling the 1-hour installation token cache instead of decrypting PEM keys and minting a fresh JWT/token on every API call. Cache entries invalidate on App update or deletion.
- Known no-op GitHub webhooks (unsupported events, feature-branch/tag pushes, non-close/reopen PR or issue actions, bot/stranger/unmentioned comments) fast-path to `ignored` at ingestion without queuing redundant `github.webhook.process` jobs, and plain `connection.sync` jobs deduplicate against active syncs for the same connection.
- Unchanged periodic `UpdateGitHubAutomationItemStatus` sync polls advance `last_synced_at` without bumping `updated_at`, fixing auto-close for PRs resolved by newer scans.
- Portfolio automation defaults modal prefills existing policies instead of resetting to disabled defaults, and the portfolio automation feed defaults to filtering `open` items.
