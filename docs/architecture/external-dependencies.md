# External Dependencies and Platform Sovereignty

Parcelot is designed to keep its core control plane, web console, database, and
job queue self-contained inside your own infrastructure. This document maps
every remaining component that relies on something outside Parcelot, grouped by
layer, along with its offline fallback and how to tighten self-sufficiency.

You can inspect the live status for your deployment at any time:

- **Console:** Settings -> Autonomy & boundaries (`/settings?tab=autonomy`)
- **CLI:** `parcelot autonomy` (or `parcelot autonomy --json`)
- **API:** `GET /api/v1/system/autonomy`
- **MCP:** `parcelot_get_autonomy_status` (read-only)

## Frontend (`apps/web`)

| Component | Control | Notes and fallback |
| --- | --- | --- |
| React console & static assets | Self-hosted | Embedded/served directly from `parcelot-api`. |
| Fonts (Instrument Sans, IBM Plex Mono) | Self-hosted | Bundled as local WOFF2 files; `welcome.html` inlines WOFF2. CSP no longer allows Google Fonts CDNs. |
| Product docs (`/docs`) | Self-hosted | Bundled from repository Markdown with offline client-side search. |
| Browser error reporting | Opt-in external | Uses `VITE_SENTRY_DSN` only when configured (can point at a self-hosted Sentry-protocol receiver such as Rustrak). |
| Advisory & forge links | User-initiated navigation | Clickable links to `osv.dev`, GitHub, and configured forges make zero runtime fetches on page load. |

## Backend control plane (`cmd/parcelot-api`)

| Component | Control | Notes and fallback |
| --- | --- | --- |
| Auth, sessions, RBAC, OIDC/SAML/SCIM engines | Self-hosted | Implemented with Go stdlib and PostgreSQL; external IdP only needed when SSO is configured. |
| Policy, VEX, SBOM, reachability, CODEOWNERS, deployments | Self-hosted | Local parsers and evaluators in Go with zero outbound calls. |
| Artifact byte plane | Self-hosted default | Stores artifacts in `PARCELOT_ARTIFACT_DIR` (`control-plane` mode); S3-compatible `object-store` is opt-in. |
| Live OSV query API (`api.osv.dev`) | External default | Override with `PARCELOT_OSV_URL`, or eliminate outbound queries by populating the local OSV mirror (`PARCELOT_OSV_MIRROR_ECOSYSTEMS`) or passing `--offline`. |
| Threat-intelligence feeds | Hybrid / cached | Defaults pull from CISA KEV, FIRST/Cyentia EPSS, OSV GCS buckets (OSV, RustSec, GoVulnDB, PyPA), GitHub Advisories (reviewed + malware), and NIST NVD. All URLs are overrideable via `PARCELOT_INTEL_*_URL`, synced into PostgreSQL, and replaceable via Ed25519-signed air-gap bundles (`parcelot airgap`). Community research (`PARCELOT_INTEL_RESEARCH_URL`) is off by default. |
| Upgrade confidence registry age | Hybrid / cached | On cache miss, makes one bounded HTTPS request to `registry.npmjs.org`, `pypi.org`, `proxy.golang.org`, `crates.io`, `rubygems.org`, `repo.packagist.org`, `api.nuget.org`, `pub.dev`, or `search.maven.org` and caches results in PostgreSQL (`package_release_meta`). |
| Supply-chain EOL & Scorecard APIs | Hybrid / opt-in | `endoflife.date` falls back to a built-in table when offline. OpenSSF Scorecard (`api.securityscorecards.dev`) is strictly opt-in per refresh. |
| Git forges & OCI registries | Opt-in external | Connects to GitHub, GitLab, Gitea, Forgejo, Bitbucket Cloud/DC, Azure DevOps, generic Git, and OCI v2 registries as configured by operators. |
| Notifications, SIEM & OTLP/Sentry | Opt-in external | SMTP, Slack, Discord, Teams, PagerDuty, Jira, Linear, webhooks, SIEM sinks (`webhook`, `syslog_tls`, `otlp_logs`), OTLP (`OTEL_EXPORTER_OTLP_ENDPOINT`), and `SENTRY_DSN` remain inactive until configured. |

## Database and queue

| Component | Control | Notes and fallback |
| --- | --- | --- |
| PostgreSQL 16 | Self-hosted | Holds relational state, transactional job queue (`FOR UPDATE SKIP LOCKED` + `LISTEN`/`NOTIFY`), HA scheduler leases, local OSV mirror records, release-age cache, and daily posture snapshots. Zero Redis, Kafka, RabbitMQ, or Elasticsearch required. |

## Isolated workers and third-party toolchains

All scanner, package-manager, and coding-agent execution runs outside `parcelot-api`:

- **Scan worker (`parcelot-scan-worker` + `parcelot-sandbox`):** requires `bubblewrap` (`bwrap`) plus operator-provisioned third-party binaries: `osv-scanner` (queries `api.osv.dev` when online), `syft` (offline SBOM), `grype` + daily vendor DB (`scripts/ensure-grype-db`), `trivy` + daily vendor DB (`scripts/ensure-trivy-db`), and optional `govulncheck`.
- **Update worker (`parcelot-update-worker`):** Renovate mode runs `renovate/renovate:39.0.0` (AGPL-3.0, queries registries/forges). MIT `lockfile-regen` mode invokes ecosystem package managers (`npm`, `pnpm`, `yarn`, `bun`, `go`, `cargo`, `uv`, `poetry`, `pdm`, `pipenv`, `bundle`, `composer`, `dotnet`, `dart`) and `git`.
- **Agent worker (`parcelot-agent-worker`):** requires operator-supplied LLM agent CLIs and credentials (`claude`, `codex`, or custom command) plus `git`. Propose-first by default (`AllowApply=false`).

## Build and release infrastructure (outside runtime)

Build/release pipelines use GitHub Actions, GHCR container images, GitHub
Releases with keyless Sigstore bundles, upstream base images (`node:24-alpine`,
`golang:1.27-alpine`, `alpine:3.23`, `postgres:16-alpine`,
`renovate/renovate:39.0.0`), the Go module proxy, and the npm registry.

## Moving toward full air-gapped operation

1. Enable `PARCELOT_OSV_MIRROR_ECOSYSTEMS` (or import signed offline bundles with `parcelot airgap import`).
2. Keep `PARCELOT_ARTIFACT_STORAGE=control-plane` (or point `object-store` at a self-hosted S3-compatible store such as MinIO/RustFS).
3. Run Grype and Trivy with pre-provisioned read-only databases (`ensure-grype-db`, `ensure-trivy-db`).
4. Point `OTEL_EXPORTER_OTLP_ENDPOINT`, `SENTRY_DSN`, and `VITE_SENTRY_DSN` at self-hosted observability backends or leave them unset.
5. Use self-hosted Git forges (Gitea, Forgejo, GitLab self-managed, Bitbucket DC) and internal package/OCI mirrors if egress to public registries is restricted.
