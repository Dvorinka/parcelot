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
  <a href="#showcase">Showcase</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#deployment">Deployment</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://parcelot.tdvorak.dev/">Live site</a>
</p>

# Parcelot

Parcelot is a source-available, self-hosted dependency-intelligence and software
supply-chain security control plane. It inventories repository dependency files
across multiple forges, executes pinned scanners in isolated workers,
preserves byte-verified evidence, matches it against customer-local
vulnerability intelligence, and exposes results through a dashboard, CLI,
REST/OpenAPI API, and MCP server.

Parcelot orchestrates proven tools instead of reimplementing them: OSV-Scanner,
Syft, Grype, Trivy, and Renovate execute strictly outside `parcelot-api` in
leased, sandboxed workers with zero PostgreSQL credentials.

Status: build `2.3.1`, schema `0001`..`0075`. The full product roadmap and
release history live in [docs/product/roadmap.md](docs/product/roadmap.md) and
[CHANGELOG.md](CHANGELOG.md).

## Why Parcelot

- **Evidence before decoration** - scan inputs and outputs are immutable,
  size- and SHA-256-verified artifacts. Unreadable lockfiles fail explicitly as
  incomplete scans instead of passing as clean.
- **One next action** - the board sizes every vulnerable package by advisory
  impact, uses contrast for severity, and reserves coral for the single upgrade
  to do next.
- **Strict isolation boundary** - scanners, updaters, and remediation agents
  run out of process under leased jobs, heartbeats, cancellation, seccomp, zero
  capabilities, default-drop egress, and cgroup limits.
- **Self-hosted and offline-ready** - Go API, PostgreSQL 16, React 19 console,
  `PARCELOT_OFFLINE_MODE` hard egress guard, local streaming OSV mirror with
  one-shot bootstrap, Ed25519-signed air-gap bundles and admin export/import
  APIs, and offline searchable `/docs`. Zero mandatory SaaS accounts or
  telemetry.
- **No synthetic findings** - unimplemented surfaces stay explicit rather than
  showing fake rows or inert controls.

## Showcase

![Parcelot overview board showing impact-sized package parcels, severity contrast, and factual upgrade confidence](apps/web/public/showcase/hero-board.png)

Every vulnerable package across your repositories renders as a parcel sized by
real advisory counts. Selecting a package exposes semver distance, cached
public-registry release age, and cross-repository PR outcomes without invented
risk scores.

![Parcelot vulnerabilities queue with CODEOWNERS ownership and production context beside the four-step immutable scan story](apps/web/public/showcase/triage-and-scan.png)

Filter vulnerabilities by severity, ecosystem, dependency scope, reachability,
CODEOWNERS owner, or linked deployment environment from a single bar, or switch
to keyboard triage (`A` / `R` / `S`). Each scan tells a four-step story of what
was read, what failed to parse, what was found, and what changed since the
prior scan.

![Parcelot zoomed repository board beside fleet-wide dependency version sprawl](apps/web/public/showcase/project-and-sprawl.png)

Project detail zooms one repository beside its latest scan coverage, org policy
verdict, and PR gate controls. Dependencies groups packages across the fleet
so version sprawl is visible at a glance.

![Parcelot Connect page creating a read-only agent token, copying MCP client config and showing last agent connection time](apps/web/public/showcase/connect.png)

The Connect page creates least-privilege tokens (read-only by default), copies
stdio or streamable HTTP configs for Claude Code, Codex, Cursor, OpenCode and
VS Code, and shows the last agent connection timestamp from token last-used
metadata. Verified at 1440px and 390px in Ink and Paper with zero horizontal
overflow and zero serious/critical axe violations.

![Parcelot Paper light theme tile minimaps paired with the 390px Ink mobile console](apps/web/public/showcase/themes-and-mobile.png)

Both Ink (dark) and Paper (light) themes keep strict contrast, zero raw hex in
views, full keyboard focus trapping/restoration, and complete 390px parity with
zero serious or critical axe violations.

## Architecture

![Parcelot seven-binary architecture and trust boundaries](apps/web/public/showcase/architecture.png)

### Binaries

| Binary | Source | Role & trust boundary |
| --- | --- | --- |
| `parcelot-api` | `cmd/parcelot-api` | Control-plane HTTP API, embedded SPA, `/welcome`, offline `/docs`, auth/OIDC/SAML/SCIM, provider sync, PostgreSQL queue (`LISTEN`/`NOTIFY`), policy engine, and orchestration. Executes zero scanner, updater, or agent code. |
| `parcelot` | `cmd/parcelot` | Dual-mode CLI: complete `<noun> <verb>` client for every non-excluded API operation (`--json`, profiles, `--dry-run`, `--yes`, `--watch`, completion, `doctor`, `mcp install`), standalone serverless CI scanning (`parcelot ci scan`), device login (`parcelot connect`), Ed25519 air-gap bundles (`parcelot airgap`), and scheduled Kubernetes workload sync (`parcelot cluster-sync`). |
| `parcelot-scan-worker` | `cmd/parcelot-scan-worker` | External worker running pinned OSV-Scanner, Syft, Grype, and Trivy over HTTPS leases. Zero PostgreSQL credentials. |
| `parcelot-sandbox` | `cmd/parcelot-sandbox` | Default rootless Linux `bubblewrap` supervisor enforcing namespaces, cBPF seccomp, zero capabilities, bounded `noexec` tmpfs, and cgroup resource limits. |
| `parcelot-update-worker` | `cmd/parcelot-update-worker` | External MIT update worker running isolated Renovate `parcelot.update.v1` plan/apply (ADR 0002) and the MIT `lockfile-regen` engine (`ALLOW_APPLY=false` default). |
| `parcelot-agent-worker` | `cmd/parcelot-agent-worker` | External propose-first remediation agent runner (`command`, `claude-code`, `codex` adapters) with zero credentials in propose phase. |
| `parcelot-mcp` | `cmd/parcelot-mcp` | Official MCP server speaking revision `2025-11-25` over stdio (`parcelot-mcp`) and streamable HTTP (`POST /api/v1/mcp` on `parcelot-api`): 27 task-shaped tools (20 read-only + 7 opt-in write, preview-first with `confirm=true`) plus all 54 legacy tool names as callable aliases for one release. |

## Capabilities

| Area | Shipped |
| --- | --- |
| Dependency parsing (`parcelot-dependency-parser/5`) | npm, pnpm, Yarn (Classic/Berry), Bun, Go, Python (pip/Poetry/uv/Pipenv/PDM), Cargo, Ruby/Bundler, PHP/Composer, Maven/Gradle, NuGet, Dart/Pub, Swift (`Package.resolved`), Elixir (`mix.lock`), Conan, Julia, R (`renv.lock`), Haskell (cabal freeze/`stack.yaml.lock`), Helm (`Chart.lock`), CocoaPods (`Podfile.lock`), Carthage (`Cartfile.resolved`), Terraform lock, GitHub Actions, Dockerfile/Compose - normalized to Package URL rows with graph-derived scope/exposure |
| Scanning & reachability | Pinned OSV-Scanner 2.3.1, Grype 0.122.1, Trivy 0.76.2, Syft 1.57.2; manifest-only, sanitized full-repository archive, and digest-pinned container-image scans (`TargetContainerImage`, brokered private registry auth); server-side OSV quick scans; `govulncheck` + Go/JS/Python AST reachability; incomplete-scan gating for corrupt lockfiles; incremental monorepo rescans (`--incremental`) |
| Intelligence & ownership | Customer-local KEV, EPSS, OSV, GHSA, NVD, RustSec, Go vuln DB, OpenSSF malicious, and PyPA mirrors; streaming local OSV mirror with one-shot bootstrap and private registry/EOL overrides; signed air-gap export/import APIs; per-feed last-success and staleness in Intelligence and Settings -> Autonomy; CODEOWNERS parsing, owner display, and owner-based notification routing; Compose/Kubernetes deployment linking plus scheduled `parcelot cluster-sync` workload snapshots and runtime-live KEV correlation |
| SBOM & compliance | Deterministic CycloneDX 1.6 and SPDX 2.3 export with NTIA/CRA enrichment, external CycloneDX/SPDX import, cross-scan diff, OpenVEX 0.2.0 lifecycle, and compliance profiles (`cra`, `nis2`, `soc2`, `iso27001`, `ntia`) |
| Updates & automation | Approval-gated Renovate `parcelot.update.v1` boundary plus MIT `lockfile-regen` covering npm, pnpm, Yarn, Bun, Go, Cargo, uv, Poetry, PDM, Pipenv, Bundler, Composer, NuGet, and Pub (draft PRs, scripts disabled, `ALLOW_APPLY=false` default); factual upgrade confidence (semver distance, registry release age, cross-repo PR outcomes); confidential-by-default PRs/issues and native Check Run/commit-status gating |
| Remediation & enterprise | Governed remediation plans with verification scans, dual-control bulk risk acceptances, propose-first agent tasks, OIDC PKCE SSO, SAML 2.0 SP, SCIM 2.0 provisioning, org/team/project ACLs, central Org Policy Engine, audit CSV export, HA leader-fenced SIEM streaming (`webhook`/`syslog_tls`/`otlp_logs`), posture trends, and executive reports |
| Optional AI | [Project drafts and spending limits](docs/operations/ai-providers.md) with provider opt-in, cited suggestions, usage and cost estimates, and a provider-free CLI/MCP path |
| Operations & access | HA scheduler leases, `LISTEN`/`NOTIFY` job wakeups, worker-pool drain/enable/disable, Prometheus `/metrics`, OTLP/HTTP tracing, opt-in Sentry, 8 notification modes with event alerts and digests, `PARCELOT_OFFLINE_MODE` egress guard, ETag/304 conditional hot reads, streamed CSV/SBOM/SARIF exports, Ed25519 air-gap bundles, Compose/systemd/Helm charts, React 19 console with persisted Board plans, "Fix this week" ranked actions and inline triage, CLI, OpenAPI, Connect page, task-shaped 27-tool MCP server (stdio + streamable HTTP) with 54 legacy aliases |

## Provider Support

| Provider | Read / sync | Webhook | Write (PRs / issues / status) | Notes |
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

Tagged releases publish Linux and macOS `amd64`/`arm64` archives with all
seven binaries, `SHA256SUMS`, `install.sh`, and a keyless Sigstore bundle:

```sh
curl -fsSL https://github.com/Dvorinka/parcelot/releases/latest/download/install.sh | sh
"$HOME/.local/bin/parcelot" version
```

Pin a version with `PARCELOT_VERSION=v2.3.1`, choose a directory with
`PARCELOT_INSTALL_DIR=/usr/local/bin`, or set `PARCELOT_INSTALL_ALL=1` to
install all seven binaries. Verify the signature with Cosign:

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
parcelot connect --url https://parcelot.example.invalid
scripts/adoption-quickstart   # clean-HOME endpoints check + shield fixture block
```

### Connect agents and CLI (control plane required)

```sh
# Terminal: device auth, PARCELOT_TOKEN env or piped token (never a --token argument)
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

The console `/connect` page creates least-privilege tokens (read-only by
default), copies per-client configs, and shows when an agent last connected.
Human approvals are never exposed over MCP. See [docs/cli.md](docs/cli.md) and
[docs/mcp.md](docs/mcp.md); all coverage decisions are generated in
[docs/api-coverage.md](docs/api-coverage.md) and enforced by CI.

### Local development

Requires Go 1.27+, Node 24+, pnpm 12+, PostgreSQL 16+, Docker, and `just`:

```sh
cp .env.example .env
just compose-up    # PostgreSQL on localhost:15432
just api           # terminal 1 - http://localhost:18080 (loads .env)
just web           # terminal 2 - http://localhost:5173
```

`just` loads `.env` into every recipe. Development bootstrap credentials
default to `admin@parcelot.local` / `parcelot-admin-password`; always override
them via `PARCELOT_BOOTSTRAP_EMAIL` and `PARCELOT_BOOTSTRAP_PASSWORD` outside
local development.

Verify the repository:

```sh
./scripts/verify           # formatting, OpenAPI freshness, version parity, lint, tests, build
just backend-dbtest        # PostgreSQL -race -tags=dbtest suite
just web-e2e               # Playwright desktop/mobile & axe accessibility suite
./scripts/verify --runtime # sandbox probes, live API, scanners, workers, CLI, HA scheduling
```

Public pages served directly by `parcelot-api`: `/welcome` (interactive landing
page and screenshot gallery) and `/docs` (offline-searchable documentation built
from repository markdown).

## Deployment

Production Compose pulls multi-arch GHCR images (`ghcr.io/dvorinka/parcelot-*`,
default tag `2.3.1`; override with `PARCELOT_VERSION`) and fails closed unless
secrets and `PARCELOT_PUBLIC_URL` are explicitly configured:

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

Systemd units live in `deployments/systemd/`. Full deployment and scaling
guides: [production runbook](docs/operations/production-runbook.md),
[workers](docs/operations/workers.md), and
[enterprise](docs/operations/enterprise.md).

## Documentation

| Category | Guides |
| --- | --- |
| Operations | [Production runbook](docs/operations/production-runbook.md) · [Workers](docs/operations/workers.md) · [Enterprise (SSO/SAML/SCIM/SIEM)](docs/operations/enterprise.md) · [Performance](docs/operations/performance.md) |
| Integrations | [Adoption kit](docs/integrations/adoption-kit.md) · [CI/CD & CLI](docs/integrations/ci-cd.md) · [CLI reference](docs/cli.md) · [Providers & registries](docs/integrations/providers.md) · [GitHub automation](docs/integrations/github-automation.md) · [Notifications](docs/integrations/notifications.md) · [Upgrade confidence](docs/integrations/upgrade-confidence.md) · [MCP server (27 task-shaped tools)](docs/mcp.md) · [API coverage map](docs/api-coverage.md) · [llms.txt](llms.txt) |
| Architecture | [Overview](docs/architecture/overview.md) · [External dependencies](docs/architecture/external-dependencies.md) · [Lockfile parity vs osv-scanner](docs/development/lockfile-parity.md) · [Scanner adapters](docs/architecture/scanner-adapters.md) · [Scan worker](docs/architecture/scan-worker.md) · [Scan contract](docs/architecture/scan-worker-contract.md) · [Scan runtime](docs/architecture/scan-runtime.md) · [Findings](docs/architecture/scan-findings.md) · [Evidence quality & claims](docs/architecture/evidence-quality.md) · [Embedded taxonomy](docs/architecture/taxonomy.md) · [SBOM export](docs/architecture/sbom-export.md) · [Intelligence](docs/architecture/vulnerability-intelligence.md) · [Compliance reports](docs/architecture/compliance-reports.md) · [Update worker](docs/architecture/update-worker.md) · [Agent worker](docs/architecture/agent-worker.md) · [Renovate boundary](docs/architecture/renovate-boundary.md) |
| Security & research | [Hardening invariants](docs/development/security.md) · [Sandbox isolation proof](docs/development/scan-isolation-design.md) · [Licensing constraints](docs/research/licensing.md) · [Competitive analysis](docs/research/competitive-analysis.md) |
| Product & brand | [Roadmap](docs/product/roadmap.md) · [Design system](docs/product/visual-system.md) · [Identity](docs/product/visual-identity.md) · [Changelog](CHANGELOG.md) |

## Contributing & Community

- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Support & troubleshooting: [SUPPORT.md](SUPPORT.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Security disclosures: [SECURITY.md](SECURITY.md)

## License

FSL-1.1-ALv2 - source-available, free for internal use and self-hosting; competing commercial use requires a commercial license. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md); each release converts to Apache-2.0 after two years. Third-party scanner and vulnerability-data
licenses remain with their respective projects and are documented in
[docs/research/licensing.md](docs/research/licensing.md).

No trademark clearance has been completed for the name "Parcelot"; perform a
trademark search before commercial use.
