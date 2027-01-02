<p align="center">
  <img src="docs/brand/banner.png" width="100%" alt="Parcelot: every dependency in its place, the one upgrade to do next in coral">
</p>

<p align="center">
  <a href="https://github.com/Dvorinka/parcelot/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Dvorinka/parcelot/ci.yml?branch=main&style=flat-square&label=CI&color=26292f&labelColor=1c1e22" alt="CI status"></a>
  <a href="https://github.com/Dvorinka/parcelot/releases/latest"><img src="https://img.shields.io/github/v/release/Dvorinka/parcelot?style=flat-square&label=release&color=ff5a50&labelColor=1c1e22" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-FSL--1.1--ALv2-26292f?style=flat-square&labelColor=1c1e22" alt="FSL-1.1-ALv2 license"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.27%2B-26292f?style=flat-square&labelColor=1c1e22" alt="Go 1.27+"></a>
  <a href="https://github.com/Dvorinka/parcelot/pkgs/container/parcelot-api"><img src="https://img.shields.io/badge/GHCR-amd64%20%7C%20arm64-26292f?style=flat-square&labelColor=1c1e22" alt="Multi-arch GHCR images"></a>
</p>

<p align="center">
  <a href="#why-parcelot">Why</a> ·
  <a href="#platform-capabilities">Capabilities</a> ·
  <a href="#showcase">Showcase</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security--enterprise-readiness">Security</a> ·
  <a href="#cryptographic-posture--post-quantum-roadmap">Post-quantum</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#deployment">Deployment</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="https://parcelot.tdvorak.dev/">Live site</a>
</p>

# Parcelot

**Parcelot is the self-hosted dependency-security control plane for teams that cannot outsource trust.**

It inventories dependencies across repositories and forges, runs pinned scanners in isolated workers, preserves byte-verified evidence, matches findings against customer-local threat intelligence, enforces policy in CI and at install time, and turns the next safe upgrade into a reviewable change.

Parcelot orchestrates proven tools rather than reimplementing them: OSV-Scanner, Syft, Grype, Trivy, and Renovate execute strictly outside `parcelot-api` in leased, sandboxed workers with zero PostgreSQL credentials.

Status: build `2.5.0`, schema `0001`..`0098`. The full product roadmap and release history live in [docs/product/roadmap.md](docs/product/roadmap.md) and [CHANGELOG.md](CHANGELOG.md).

## Why Parcelot

| Principle | What it means in the product |
| --- | --- |
| **Evidence before decoration** | Scan inputs and outputs are immutable, size- and SHA-256-verified artifacts. Corrupt or unreadable lockfiles fail as incomplete scans instead of passing as clean. |
| **One next action** | The Board sizes every vulnerable package by advisory impact, uses contrast for severity, and reserves coral for the single upgrade to do next. |
| **Strict execution boundary** | Scanners, updaters, modules, detonation probes, and remediation agents run out of process under leases, heartbeats, cancellation, seccomp, zero capabilities, default-drop egress, and cgroup limits. |
| **Self-hosted and offline-ready** | Go API, PostgreSQL 16, and React 19 console run in your environment. `PARCELOT_OFFLINE_MODE`, a streaming local OSV mirror, Ed25519-signed air-gap bundles, and offline searchable `/docs` keep disconnected deployments fully operational. |
| **No synthetic findings** | Unimplemented capabilities stay explicit rather than rendering fake rows, inert controls, or invented risk scores. |
| **One control plane, every surface** | UI, CLI, OpenAPI/REST, and MCP expose the same authenticated capabilities under the same scopes and approval boundaries. |

## Showcase

![Parcelot overview board showing impact-sized package parcels, severity contrast, and factual upgrade confidence](apps/web/public/showcase/hero-board.png)

Every vulnerable package across your repositories renders as a parcel sized by real advisory counts. Selecting a package exposes semver distance, cached public-registry release age, and cross-repository PR outcomes without invented risk scores.

![Parcelot vulnerabilities queue with CODEOWNERS ownership and production context beside the four-step immutable scan story](apps/web/public/showcase/triage-and-scan.png)

Filter vulnerabilities by severity, ecosystem, dependency scope, reachability, CODEOWNERS owner, or linked deployment environment from one bar, or use keyboard triage (`A` / `R` / `S`). Each scan tells the four-step story of what was read, what failed to parse, what was found, and what changed since the prior scan.

![Parcelot zoomed repository board beside fleet-wide dependency version sprawl](apps/web/public/showcase/project-and-sprawl.png)

Project detail focuses one repository beside its latest scan coverage, policy verdict, public-view controls, and PR gate controls. Dependencies groups packages across the fleet so version sprawl is visible at a glance.

![Parcelot Connect page creating a read-only agent token, copying MCP client config and showing last agent connection time](apps/web/public/showcase/connect.png)

Connect creates least-privilege tokens (read-only by default), copies stdio or streamable HTTP configs for Claude Code, Codex, Cursor, OpenCode, and VS Code, and shows the last agent connection timestamp from token last-used metadata.

## Platform capabilities

### Dependency and software inventory

- **[Parser coverage](docs/development/parser-coverage.md)** (`parcelot-dependency-parser/5`): npm, pnpm, Yarn Classic/Berry, Bun (text lockfile), Go, pip, Poetry, uv, Pipenv, PDM, Cargo, Bundler, Composer, Maven, Gradle, NuGet, Dart/Pub, Swift `Package.resolved`, Elixir `mix.lock`, Conan, Julia, R `renv.lock`, Haskell cabal/stack, Helm `Chart.lock`, CocoaPods `Podfile.lock`, Carthage `Cartfile.resolved`, Terraform lock, GitHub Actions, Dockerfile, and Compose.
- **Normalized graph data**: Package URL rows with graph-derived scope and exposure (`runtime`, `development`, `unknown`), monorepo workspaces, per-file evidence, and dependency version sprawl across the fleet.
- **Repository and registry visibility**: multi-forge sync (GitHub App/PAT, GitLab, Gitea, Forgejo, Bitbucket Cloud/DC, Azure DevOps, generic Git) plus OCI v2 registry digest discovery and pinned `sha256:` image scan queueing.

### Scanning and isolation

- **Pinned scanners**: OSV-Scanner, Syft, Grype, and Trivy run in external leased workers; server-side OSV quick scans cover fast feedback; manifest-only, sanitized full-repository archive, and digest-pinned container-image scans are supported.
- **Reachability and coverage**: Go, JavaScript and Python repository analysis, [govulncheck and expiring runtime observations](docs/architecture/reachability.md), incremental monorepo rescans, incomplete-scan gating, four-step scan story (what was read, what failed, what was found, what changed).
- **Sandboxed execution**: default rootless Linux `bubblewrap` supervisor with namespaces, cBPF seccomp, zero capabilities, bounded `noexec` tmpfs, cgroup memory/PID/CPU/disk limits, and fail-closed host capability checks.
- **Signed modules**: Ed25519-verified `parcelot.module.v1` archives execute only in sandboxed scan workers under capability-derived network and write policies.
- **Behavioral detonation**: opt-in package detonation inside `parcelot-sandbox` captures process, file, network, and blocked-syscall evidence, signed by the worker and explicitly labelled behavioral evidence, never sole block authority.

### Threat intelligence, freshness, and early warning

- **Customer-local mirrors**: CISA KEV, FIRST EPSS, OSV (plus per-ecosystem OSV exports), GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, PyPA, CISA Vulnrichment, optional licensed CSAF 2.0 provider feeds, endoflife.date, and OpenSSF Scorecard metadata with license, attribution, redistribution, and freshness provenance.
- **Delta event engine**: staged reconciliation emits typed advisory, KEV, EPSS, feed, and match delta events; unchanged syncs debounce without touching match rows; affected-project-only rebuilds reduce sync work.
- **Watchtower threat watch**: per-tenant brief and timeline of relevant advisory/KEV/EPSS deltas and explicitly identifier-matched news; news without a CVE/GHSA identifier stays unverified and never creates findings or matches.
- **Embedded CWE taxonomy**: 957-entry MITRE CWE lookup with source/license/provenance and clickable CWE tags across intelligence and findings.
- **Signed intelligence snapshots**: every air-gap export carries a signed `parcelot.intel.snapshot.v1` manifest with per-source digests, data timestamps, license/attribution metadata and an Ed25519 signature; optional `since_snapshot_id` delta bundles export only changed sources, import verifies both signatures and every payload digest before apply, and reports/findings attach the latest applied snapshot id.
- **BYO-key threat connectors**: tenant-local Patchstack, Snyk, Socket and Gen connectors with sealed write-only API keys, bounded fetch/normalization, per-item license/provenance/raw digest metadata, Integrations console tab, CLI/MCP, and immediate cascade deletion on disconnect.

### Prevention, policy, and remediation

- **Pre-install defense**: `parcelot shield` wraps 15 package-manager shims, evaluates local allow/warn/block policy, malicious feeds, control-plane package risk signals, and scoped dual-control exceptions before an install runs; offline signed decision cache and audit log included.
- **Static package analysis**: bounded ZIP/tar.gz archive inspection for network calls, shell chaining, credential paths, obfuscation, lifecycle hooks, and embedded binaries.
- **Virtual patch mitigation rules**: deterministic Coraza/ModSecurity SecLang and ingress annotations generated from advisory version evidence and request signatures; log-only default, draft-only creation, dual-control admin approval, bounded expiry and positive/negative fixture harness. Never auto-applied.
- **Risk signals**: 10 explainable package risk signals with evidence links, confidence, license, expiry, and dual-control overrides; package risk pages show identity, affected versions, repositories, and registry coverage.
- **Policy gates**: central organization policy (licenses, malicious packages, unpinned actions, floating images, EOL runtimes, SLAs, severity thresholds), native GitHub Check Runs and forge commit statuses, PR comments, and opt-in public gate views.
- **Public policy gate views**: project-, repository-, or GitHub-account-scoped shares, disabled by default, with customizable title/subtitle/sections and optional expiry; confidential disclosure always redacts violation detail. Specific `/gates/{evaluation_id}` links show the matching PR/commit evaluation instead of a generic project page.
- **Safe updates**: approval-gated Renovate `parcelot.update.v1` boundary plus MIT `lockfile-regen` across npm/pnpm/Yarn/Bun, Go, Cargo, uv/Poetry/PDM/Pipenv, Bundler, Composer, NuGet, and Pub; draft PRs, scripts disabled, `ALLOW_APPLY=false` default, confidential PRs by default, and factual upgrade confidence without invented scores.
- **Remediation workflow**: governed remediation plans with verification scans, dual-control bulk risk acceptances, propose-first agent tasks, OpenVEX assessments, and idempotent GitHub automation items.

### SBOM, compliance, and reporting

- **SBOM**: deterministic CycloneDX 1.6 and SPDX 2.3 export with NTIA/CRA enrichment, external SBOM import, and cross-scan diff; streamed exports for large evidence sets.
- **External evidence ingest**: strict SARIF 2.1.0, `parcelot.findings.v1`, CSAF 2.0, and OpenVEX 0.2.0 imports preserve raw and normalized artifacts, dedupe keys, and engine provenance without executing external engines in the API; [multi-engine reports](docs/architecture/ingestion.md) retain each SARIF driver and version. Correlations link back to the scan request and distinguish image digests, independent agreement and conflicts.
- **Reporting**: compliance profiles (`cra`, `nis2`, `soc2`, `iso27001`, `ntia`), portfolio and project reports, posture trends, executive summaries, evidence-quality grades, license evidence with SPDX obligations/review states and rationale, and audit CSV/API exports.

### Developer and agent surfaces

- **Console**: React 19 console with Ink/Paper themes, 1440px and 390px parity, keyboard triage and command palette, Board with persisted plans, ranked "Fix this week", project detail, public gate pages, and a searchable offline `/docs` reader.
- **CLI**: dual-mode `parcelot` client for every non-excluded API operation plus standalone `parcelot ci scan`, device login, offline profiles, `--json`, `--dry-run`, `--watch`, completion, `doctor`, and `mcp install`.
- **REST/OpenAPI**: versioned API with generated TypeScript client and CLI/MCP catalog parity enforced in CI; `/llms.txt` and `/.well-known/agents.json` describe public agent metadata without tenant data.
- **MCP**: streamable HTTP and stdio server with 27 task-shaped tools (20 read-only + 7 opt-in write tools that preview first and require `confirm=true`), 54 callable legacy aliases for one release, and human approval endpoints excluded from MCP.
- **Public trust surfaces**: `/welcome`, `/docs`, `/public/{public_id}`, and `/gates/{evaluation_id}` served by the same binary with opt-in sharing and confidential redaction.
- **Runtime settings**: typed registry covering every non-bootstrap config env key, persisted overrides with app override > ENV > default precedence and sealed secrets, managed ENV atomic 0600 writeback with drift/sync, Settings -> Runtime UI, `parcelot settings list|get|set|unset|sync|diff|schema`, and MCP actions with preview/confirm. Bootstrap values stay ENV-only.

### Security and enterprise readiness

| Capability | Shipped |
| --- | --- |
| **Identity** | Local Argon2id accounts, OIDC PKCE SSO, SAML 2.0 SP (signature/wrapping/audience/replay/expiry tests), SCIM 2.0 provisioning and deprovisioning with session/token revocation |
| **Access control** | Organization roles (`owner`/`admin`/`member`), team and repository ACLs (`read`/`triage`/`maintain`), scoped API tokens, least-privilege Connect defaults, and MCP scope enforcement |
| **Data protection** | AES-256-GCM sealed provider/SSO/registry/notification secrets under `PARCELOT_SECRET_KEY`; opaque hashed sessions and API tokens; CSRF/origin checks; CSP and security headers |
| **Supply-chain integrity** | Verified webhooks with replay protection, immutable SHA-256 artifacts, incomplete-scan gating, evidence provenance, signed modules, signed air-gap bundles |
| **Auditability and operations** | Audit events API/CSV, SIEM streaming (`webhook`, `syslog_tls`, `otlp_logs`), Prometheus `/metrics`, OTLP/HTTP tracing, opt-in Sentry, 8 notification modes, HA scheduler leases, worker drain/disable |
| **Deployment sovereignty** | Self-hosted PostgreSQL 16; Docker Compose, systemd, and Helm; multi-arch GHCR images; Linux/macOS amd64/arm64 binaries; `PARCELOT_OFFLINE_MODE` hard egress guard; zero mandatory SaaS accounts or telemetry |
| **Trust documentation** | [Trust center](docs/operations/trust-center.md), hardening invariants, sandbox isolation design, production runbook, licensing and dependency provenance notes |

## Cryptographic posture and post-quantum roadmap

Parcelot's shipped cryptographic baseline is deliberately conservative:

- AES-256-GCM sealing for stored provider, SSO, registry, and notification secrets under `PARCELOT_SECRET_KEY`.
- Argon2id password hashing, opaque hashed sessions and API tokens, HMAC-verified webhooks, SAML signature and replay checks, and OIDC PKCE.
- Ed25519 signatures for `parcelot.module.v1` archives and air-gap bundles; signed `SHA256SUMS` release manifests with `install.sh` checksum verification and a keyless Sigstore bundle when the release runner provides OIDC.
- Container image builds with SBOM and `provenance: mode=max` attestations; pinned dependencies in `go.mod`/`go.sum` and the web lockfile.
- No custom cryptographic primitives, no home-grown post-quantum algorithms, and no unverified cryptographic claims.

**Post-quantum and cryptographic security is a planned programme (Phase 31), not a shipped claim today.** The roadmap in [docs/product/competitive-superiority-plan.md](docs/product/competitive-superiority-plan.md) defines the target scope:

- Cryptographic asset inventory and CycloneDX CBOM generation linked to assets, evidence, and ownership.
- Quantum and harvest-now-decrypt-later (HNDL) risk ranking for long-lived signatures and key exchange.
- Crypto-agility and hybrid classical+PQC signing where the ecosystem supports it.
- Live crypto posture checks, PQC migration planner and verification, NIST IR 8547 and related standards tracking.
- PQC compliance profiles, HSM/PKCS#11 key custody options, and dated readiness drills.

The [trust center](docs/operations/trust-center.md) keeps shipped controls and known gaps explicit so security reviews do not mistake roadmap scope for delivered controls.

## Architecture

![Parcelot seven-binary architecture and trust boundaries](apps/web/public/showcase/architecture.png)

### Seven binaries, explicit trust boundaries

| Binary | Role and boundary |
| --- | --- |
| `parcelot-api` | Control-plane HTTP API, embedded SPA, `/welcome`, offline `/docs`, public gate views, auth/OIDC/SAML/SCIM, provider sync, PostgreSQL queue (`LISTEN`/`NOTIFY`), policy engine, orchestration. Executes zero scanner, updater, or agent code. |
| `parcelot` | Dual-mode CLI: complete `<noun> <verb>` client (`--json`, profiles, `--dry-run`, `--yes`, `--watch`, completion, `doctor`, `mcp install`), standalone `ci scan`, `connect`, `airgap`, and `cluster-sync`. |
| `parcelot-scan-worker` | External worker running pinned OSV-Scanner, Syft, Grype, and Trivy over HTTPS leases. Zero PostgreSQL credentials. |
| `parcelot-sandbox` | Default rootless Linux `bubblewrap` supervisor enforcing namespaces, cBPF seccomp, zero capabilities, bounded `noexec` tmpfs, and cgroup limits. |
| `parcelot-update-worker` | External MIT worker running isolated Renovate `parcelot.update.v1` plan/apply (ADR 0002) and the MIT `lockfile-regen` engine (`ALLOW_APPLY=false` default). |
| `parcelot-agent-worker` | External propose-first remediation agent runner (`command`, `claude-code`, `codex` adapters) with zero credentials in propose phase. |
| `parcelot-mcp` | Official MCP server over stdio and `POST /api/v1/mcp` with 27 task-shaped tools (20 read-only + 7 opt-in write) and 54 legacy aliases. |

Workers authenticate with per-pool scoped tokens, hold no PostgreSQL credentials, and pull leases, materialization, and broker credentials provided per job over HTTPS. The control plane keeps PostgreSQL 16 as the durable system of record and job queue.

## Provider support

| Provider | Read / sync | Webhook | Write (PRs / issues / statuses) | Notes |
| --- | --- | --- | --- | --- |
| GitHub App | Yes | `POST /api/v1/webhooks/github` | Yes | Manifest flow, installation tokens, native Check Runs, shared-app support |
| GitHub PAT | Yes | `POST /api/v1/webhooks/github-pat` | Yes | Fine-grained or classic token connection |
| GitLab | Yes | `POST /api/v1/webhooks/gitlab` | Yes | PAT/OAuth, self-hosted base URL, nested subgroups |
| Gitea | Yes | `POST /api/v1/webhooks/gitea` | Yes | PAT/OAuth |
| Forgejo | Yes | `POST /api/v1/webhooks/forgejo` | Yes | Gitea-compatible API |
| Bitbucket Cloud / DC | Yes | `POST /api/v1/webhooks/bitbucket` | Yes | Cloud: PRs, issues, comments, statuses; Data Center: PRs, comments, statuses |
| Azure DevOps | Yes | `POST /api/v1/webhooks/azuredevops` | Yes | Branches, pushes, PRs, comments, commit statuses |
| Generic Git | Yes | n/a | No | HTTPS git with optional username/token |
| OCI v2 registries | Digest sync | n/a | n/a | `GET /v2/`, Bearer challenge, pinned `sha256:` image scan queueing |

Setup guides: [docs/integrations/providers.md](docs/integrations/providers.md).

## Quickstart

### Install release binaries

Tagged releases publish Linux and macOS `amd64`/`arm64` archives with all seven binaries, `SHA256SUMS`, `install.sh`, and a keyless Sigstore bundle when the release runner provides OIDC:

```sh
curl -fsSL https://github.com/Dvorinka/parcelot/releases/latest/download/install.sh | sh
"$HOME/.local/bin/parcelot" version
```

Pin a version with `PARCELOT_VERSION=v2.5.0`, choose a directory with `PARCELOT_INSTALL_DIR=/usr/local/bin`, or set `PARCELOT_INSTALL_ALL=1` to install all seven binaries. When `SHA256SUMS.sigstore.json` is published with the release, verify it with Cosign:

```sh
curl -fsSLO https://github.com/Dvorinka/parcelot/releases/latest/download/SHA256SUMS
curl -fsSLO https://github.com/Dvorinka/parcelot/releases/latest/download/SHA256SUMS.sigstore.json
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp 'https://github.com/Dvorinka/parcelot/\.github/workflows/release-binaries.yml@refs/tags/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

### Standalone CLI scan (no server required)

```sh
parcelot ci scan . --fail-on high --sarif parcelot.sarif --sbom parcelot.cdx.json
parcelot ci scan . --incremental prior.json --json next.json

# Clean-HOME adoption proof: endpoints check plus shield fixture block
scripts/adoption-quickstart
```

### Local development

Requires Go 1.27+, Node 24+, pnpm 12+, PostgreSQL 16+, Docker, and `just`:

```sh
cp .env.example .env
just compose-up    # PostgreSQL on localhost:15432
just api           # terminal 1 - http://localhost:18080 (loads .env)
just web           # terminal 2 - http://localhost:5173
```

`just` loads `.env` into every recipe. Development bootstrap credentials default to `admin@parcelot.local` / `parcelot-admin-password`; always override them via `PARCELOT_BOOTSTRAP_EMAIL` and `PARCELOT_BOOTSTRAP_PASSWORD` outside local development.

### Connect CLI and agents

```sh
# Terminal: device auth, PARCELOT_TOKEN env, or piped token (never a --token argument)
parcelot connect --url https://parcelot.example.invalid
printf '%s' "$PARCELOT_TOKEN" | parcelot connect --url https://parcelot.example.invalid --token-stdin --profile prod
parcelot doctor --json
parcelot scan list --json
parcelot scan get <scan-id> --watch

# MCP clients: preview, then write config preserving existing settings
parcelot mcp install claude
parcelot mcp install codex
parcelot mcp install cursor
parcelot mcp install opencode
parcelot mcp install vscode

# Streamable HTTP MCP (same bearer token auth and scopes as the API)
# POST https://parcelot.example.invalid/api/v1/mcp
```

The console `/connect` page creates least-privilege tokens, copies per-client configs, and shows when an agent last connected. Human approvals are never exposed over MCP. See [docs/cli.md](docs/cli.md), [docs/mcp.md](docs/mcp.md), and the generated [docs/api-coverage.md](docs/api-coverage.md).

### Verify the repository

```sh
./scripts/verify           # formatting, OpenAPI freshness, version parity, lint, tests, build
just backend-dbtest        # PostgreSQL -race -tags=dbtest suite
just web-e2e               # Playwright desktop/mobile and axe accessibility suite
just settings-e2e          # built API, CLI and MCP + Chromium, disposable Compose database
./scripts/verify --runtime # sandbox probes, live API, scanners, workers, CLI, HA scheduling
```

Public pages served directly by `parcelot-api`: `/welcome` (interactive landing page and screenshot gallery), `/docs` (offline-searchable documentation built from repository markdown), `/public/{public_id}` (opt-in shared gate view), and `/gates/{evaluation_id}` (specific gate detail).

## Deployment

Production Compose pulls multi-arch GHCR images (`ghcr.io/dvorinka/parcelot-*`, default tag `2.5.0`; override with `PARCELOT_VERSION`) and fails closed unless secrets and `PARCELOT_PUBLIC_URL` are explicitly configured:

```sh
export PARCELOT_POSTGRES_PASSWORD='generate-a-long-random-database-password'
export PARCELOT_SECRET_KEY='generate-exactly-32-random-bytes!!'
export PARCELOT_BOOTSTRAP_PASSWORD='generate-a-long-random-admin-password'
export PARCELOT_PUBLIC_URL='https://parcelot.example.invalid'

docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.prod.yml up -d
docker compose -f deployments/docker-compose.yml -f deployments/docker-compose.prod.yml \
  --profile scan-worker --profile update-worker --profile agent-worker up -d
```

Helm defaults to the same published GHCR images:

```sh
helm upgrade --install parcelot deployments/helm/parcelot \
  --namespace parcelot --create-namespace
```

Systemd units live in `deployments/systemd/`. Runtime configuration can be managed from Settings -> Runtime, `parcelot settings ...`, or MCP; persisted overrides win over ENV and reconcile `PARCELOT_ENV_FILE` (default `/etc/parcelot/api.env`). Only bootstrap values (`PARCELOT_ENV`, `PARCELOT_DATABASE_URL`, `PARCELOT_SECRET_KEY`, `PARCELOT_HTTP_ADDR`, `PARCELOT_WEB_DIR`, `PARCELOT_BOOTSTRAP_*`, ENV file paths) remain ENV-only. Full deployment, HA, backup/restore, and scaling guides: [production runbook](docs/operations/production-runbook.md), [workers](docs/operations/workers.md), and [enterprise](docs/operations/enterprise.md).

## Roadmap and planned capabilities

Parcelot ships in verified slices and keeps planned capabilities visibly separate from shipped behavior. See the [roadmap](docs/product/roadmap.md), [execution ledger](docs/development/execution-state.json), and [competitive-superiority plan](docs/product/competitive-superiority-plan.md).

Phases 23-32 core capabilities are implemented through migration `0097` (8 binaries, 27 task-shaped MCP tools + 54 legacy aliases). Owner-blocked items remain `R-02` (production agent credentials/CLI) and `R-03` (trademark clearance).

- **Phase 24 - scanning and security graph (shipped, `0082`..`0086`):** reachability tiers, license evidence, cross-engine correlation, Sigstore/attestation verification, unified security graph, malware scanning, threat feeds, opt-in attack-surface modules, `/security` console, and offline security bundles.
- **Phase 25 - agentic-era safety (shipped, `0089`, `0092`, `0096`):** AI-BOM & MCP/skill scanner, AARTS v0.1 runtime hooks, `parcelot agent-guard`, PR guardrails, grounded `POST /api/v1/ai/query`, model artifact safety scanning, and MCP gateway policy controls.
- **Phase 26 - remediation that lands (shipped, `0093`):** staged remediation campaigns, release-note evidence checks, policy-gated auto-merge (default kill switch off), and `parcelot fix`.
- **Phase 27 - universal project parity (shipped, `0091`):** Ecosystem Wave 2 parsers (Nix, Conda, CPAN, Bazel, Scala + mobile corpus parity) and covering portfolio performance indexes.
- **Phase 28 - enterprise governance (shipped, `0094`):** compliance evidence packs, legal holds, retention pruning, custom IAM roles, CIDR access policies, `/.well-known/security.txt`, DR/resilience scripts, and module registry CLI.
- **Phase 29 - live project monitoring (shipped, `0095`):** verified assets, email/DNS/app posture drift, bounded DMARC XML, syslog/CEF/LEEF/Suricata/Zeek log normalization, `/security?tab=live`, and the strictly passive 8th binary `parcelot-sensor`.
- **Phase 30 - hardening and response coverage (shipped, `0088`, `0090`, `0096`):** repo/CI posture scanner, CVSS v4.0 + CISA SSVC prioritization, `parcelot.policy.v1` policy-as-code + `AdmissionReview v1` gate, security cases with SLAs and ticket export payloads, TOTP/passkey/step-up foundations, key rotation helper, and advisory-locked SHA-256 audit hash chaining.
- **Phase 31 - post-quantum and cryptographic security (shipped, `0087`, `0097`):** `PARCELOT_CRYPTO_POLICY` + `X25519MLKEM768` hybrid TLS, ML-KEM-768 envelopes, `parcelot.hybridsig.v1` dual-signature container, `KeyCustodyProvider` (local sealed + mock HSM interface), live TLS hybrid probe, CycloneDX 1.6 CBOM with SSH/JWT/TLS/Sigstore/GPG extractors and fuzz coverage, Mosca HNDL calculator, informational NIST/CNSA/BSI/NIS2/CRA scorecards, standards watch list, and `/crypto` console.
- **Phase 32 - optional AI enhancements (shipped, default off, `0097`):** encrypted provider connections, budgets, usage ledger, cited project drafts, provider model discovery, per-user AI opt-out with optional inline assist cards on `/vulnerabilities` and `/watchtower`, and invoice usage reconciliation. Full external article/build context ingestion remains optional future work.

## Documentation

| Category | Guides |
| --- | --- |
| **Operations** | [Production runbook](docs/operations/production-runbook.md) · [Workers](docs/operations/workers.md) · [Enterprise (SSO/SAML/SCIM/SIEM)](docs/operations/enterprise.md) · [Compliance packs](docs/operations/compliance-packs.md) · [PQC readiness drill](docs/operations/pqc-readiness-drill.md) · [Public policy gate views](docs/operations/public-views.md) · [Trust center](docs/operations/trust-center.md) · [Performance](docs/operations/performance.md) · [Optional AI providers](docs/operations/ai-providers.md) |
| **Integrations** | [Adoption kit](docs/integrations/adoption-kit.md) · [CI/CD and CLI](docs/integrations/ci-cd.md) · [CLI reference](docs/cli.md) · [Providers and registries](docs/integrations/providers.md) · [GitHub automation](docs/integrations/github-automation.md) · [Notifications](docs/integrations/notifications.md) · [Upgrade confidence](docs/integrations/upgrade-confidence.md) · [MCP server](docs/mcp.md) · [API coverage](docs/api-coverage.md) · [llms.txt](llms.txt) |
| **Architecture** | [Overview](docs/architecture/overview.md) · [Configuration contract](docs/architecture/configuration-contract.md) · [External dependencies](docs/architecture/external-dependencies.md) · [Policy-as-code and cases](docs/architecture/policy-as-code-and-cases.md) · [Live monitoring](docs/architecture/live-monitoring.md) · [AARTS](docs/architecture/aarts.md) · [Remediation campaigns](docs/architecture/remediation-campaigns.md) · [Mitigation rules](docs/architecture/mitigation-rules.md) · [BYO connectors](docs/architecture/byo-connectors.md) · [Lockfile parity vs osv-scanner](docs/development/lockfile-parity.md) · [Scanner adapters](docs/architecture/scanner-adapters.md) · [Scan worker](docs/architecture/scan-worker.md) · [Scan contract](docs/architecture/scan-worker-contract.md) · [Scan runtime](docs/architecture/scan-runtime.md) · [Findings](docs/architecture/scan-findings.md) · [Evidence quality](docs/architecture/evidence-quality.md) · [Embedded taxonomy](docs/architecture/taxonomy.md) · [SBOM export](docs/architecture/sbom-export.md) · [Vulnerability intelligence](docs/architecture/vulnerability-intelligence.md) · [Compliance reports](docs/architecture/compliance-reports.md) · [Update worker](docs/architecture/update-worker.md) · [Agent worker](docs/architecture/agent-worker.md) · [Renovate boundary](docs/architecture/renovate-boundary.md) · [Shield policy](docs/architecture/shield-policy.md) · [Static archive analysis](docs/architecture/static-archive-analysis.md) · [Detonation](docs/architecture/detonation.md) · [Signed modules](docs/architecture/modules.md) · [Risk signals](docs/architecture/risk-signals.md) · [Package risk signals](docs/architecture/package-risk-signals.md) |
| **Security and research** | [Hardening invariants](docs/development/security.md) · [Sandbox isolation proof](docs/development/scan-isolation-design.md) · [Licensing constraints](docs/research/licensing.md) · [Competitive analysis](docs/research/competitive-analysis.md) · [Baseten research](docs/research/baseten.md) |
| **Product and brand** | [Roadmap](docs/product/roadmap.md) · [Competitive-superiority plan](docs/product/competitive-superiority-plan.md) · [Design system](docs/product/visual-system.md) · [Identity](docs/product/visual-identity.md) · [Changelog](CHANGELOG.md) |

## Contributing and community

- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Support and troubleshooting: [SUPPORT.md](SUPPORT.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Security disclosures: [SECURITY.md](SECURITY.md)

## License

FSL-1.1-ALv2 - source-available, free for internal use and self-hosting; competing commercial use requires a commercial license. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md); each release converts to Apache-2.0 after two years. Third-party scanner and vulnerability-data licenses remain with their respective projects and are documented in [docs/research/licensing.md](docs/research/licensing.md).

No trademark clearance has been completed for the name "Parcelot"; perform a trademark search before commercial use.
