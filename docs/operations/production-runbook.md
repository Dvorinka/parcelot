# Parcelot Production Operations Runbook

Date: 2027-01-01. Authoritative operational guide for running Parcelot in production. Schema `0001`..`0081` (81 migrations); see also [workers.md](workers.md), [enterprise.md](enterprise.md), and [performance.md](performance.md).

## 1. Deployment topology

Parcelot separates control-plane state from untrusted parser, scanner, and update execution:

1. **`parcelot-api`** (`cmd/parcelot-api`): stateless Go/Gin HTTP service + embedded static SPA (`apps/web/dist`) + lease-fenced internal control-plane job runner (GitHub sync, repository tree inventory, scheduled/push scan enqueueing, notification delivery). Multiple `parcelot-api` replicas coordinate singleton pollers and stale-lease cleanup through PostgreSQL `control_plane_leases` while executing queued jobs concurrently across replicas (`PARCELOT_INSTANCE_ID`, `PARCELOT_REGION`, `PARCELOT_JOB_CONCURRENCY`, `PARCELOT_JOB_LEASE_TTL`, `PARCELOT_SCHEDULER_LEASE_TTL`, `PARCELOT_WORKER_STALE_AFTER`). Holds database credentials, GitHub App keys, and `PARCELOT_SECRET_KEY`.
2. **PostgreSQL 16**: sole durable system of record (users, orgs, installations, immutable snapshots/blobs, dependency occurrences, scan requests/runs/findings/evidence, intelligence mirrors, OpenVEX assessments, update requests/runs, control-plane leases, audit events).
3. **Isolated scan workers** (`cmd/parcelot-scan-worker` + `cmd/parcelot-sandbox`): execute only inside isolated containers/hosts, pull work over HTTPS (`Authorization: Bearer parcelot_scanworker_...`) matched by `pool` (`worker_pool`) up to `PARCELOT_SCAN_WORKER_CONCURRENCY` (1–16 slots per worker, registered `max_concurrency`), run pinned `osv-scanner` (`2.3.1`), `grype` (`0.122.1`), `trivy` (`0.76.2`), and `syft` (`1.57.2`), hold **zero PostgreSQL or GitHub credentials**.
4. **Isolated update & remediation agent workers (`parcelot.update.v1` / ADR 0002 & `parcelot.agent.v1`)**: operator-deployed external runtimes (`cmd/parcelot-update-worker` + opt-in `deployments/update-worker.Dockerfile` / `deployments/docker-compose.update-worker.yml` wrapping `renovate/renovate:39.0.0`, plus `cmd/parcelot-agent-worker` supporting `command`/`claude-code`/`codex` adapters) pulling leases via `/api/v1/update-worker/*` (`Authorization: Bearer parcelot_updateworker_...`) and `/api/v1/agent-worker/*` (`Authorization: Bearer parcelot_agentworker_...`). `plan`/`propose` run credential-free (`ALLOW_APPLY=false` by default); `apply` runs only after operator approval of the exact immutable digest with `automerge: false` and repository hooks disabled.
5. **MCP server (`cmd/parcelot-mcp` and `POST /api/v1/mcp`)**: official stdio and streamable HTTP transports authenticating exclusively over HTTP API tokens (never direct PostgreSQL access; **27 task-shaped tools: 20 read-only by default plus 7 opt-in write tools** gated on `PARCELOT_MCP_ENABLE_WRITE=true` or write token scopes and server-side scopes; writes preview first with `confirm=true`; 54 legacy aliases remain callable; never `/approve`). Full reference: [docs/mcp.md](../mcp.md).

Deployment shapes: production Compose overlay
(`deployments/docker-compose.yml` + `deployments/docker-compose.prod.yml`):
the production overlay pulls the published GHCR release images
(`ghcr.io/dvorinka/parcelot-api`, `-scan-worker`, `-update-worker`,
`-agent-worker`, tag `2.5.0` by default or `${PARCELOT_VERSION}` override) and
removes local builds; workers are behind the per-worker profiles
`scan-worker`/`update-worker`/`agent-worker` - there is no single `workers`
profile. Systemd fleet
(`deployments/systemd/parcelot-{api,scan-worker,update-worker,agent-worker}.service`
with `/etc/parcelot/*.env` environment files, `User=parcelot`, `ProtectSystem=strict`,
`ReadWritePaths=/var/lib/parcelot/work`), or the production Helm chart
(`deployments/helm/parcelot/`, chart `2.5.0`, app `2.5.0`: API deployment + service
+ ingress/HPA/PDB/NetworkPolicy, configmap/secret, and scan/update/agent
worker deployments), which defaults to the same GHCR images:

```sh
helm upgrade --install parcelot deployments/helm/parcelot \
  --namespace parcelot --create-namespace \
  -f deployments/helm/parcelot/values.yaml
```

`helm install` and the production Compose overlay work without a local source
checkout or image build; use `--build` only for development.

Keep the same invariants on Kubernetes as on Compose/systemd: workers hold no
PostgreSQL credentials, `ALLOW_APPLY=false` by default, and secrets come from
the chart-managed/external secret source — never committed values. For
disconnected installs, move data with Ed25519-signed air-gap bundles
(`parcelot airgap keygen|export|verify|import`, see
[ci-cd.md](../integrations/ci-cd.md)) and mirror the OSV export/vendor pinned
engines inside the bundle source. Binary prerequisites per worker host are in
[workers.md](workers.md); env-var reference is section 6 below.

### Systemd scan-worker release tracking (production Compose autoupdate)

The production Compose overlay updates the API container on its release tag,
and the `scan-worker` profile container tracks the same
`PARCELOT_VERSION` when enabled. A host binary managed by
`deployments/systemd/parcelot-scan-worker.service` is **not** updated by
Compose, so include this step in every release rollout (or run the scan worker
through the Compose `scan-worker` profile instead and keep the unit disabled):

```sh
# 1. Drain the registered worker (POST /api/v1/scan-workers/{id}/drain or /jobs UI).
# 2. On the worker host, verify and install the same API release/commit:
sudo scripts/install-scan-worker --api-url https://parcelot.example.invalid
# 3. Restart and check local build metadata against the control plane:
sudo systemctl restart parcelot-scan-worker
parcelot-scan-worker --version
curl -fsSL https://parcelot.example.invalid/api/v1/meta
# 4. Confirm systemctl is-active parcelot-scan-worker and the worker is online,
#    then re-enable it (POST /api/v1/scan-workers/{id}/enable or /jobs UI).
```

`scripts/install-scan-worker` verifies the release `SHA256SUMS` and the
stamped binary version/commit before atomically replacing
`/usr/local/bin/parcelot-scan-worker` and `/usr/local/bin/parcelot-sandbox`;
`--version 2.5.0 --commit <sha>` pins explicitly, `--dry-run` verifies without
installing, and `--restart` restarts the unit after a verified install. All
host-specific values stay in operator commands/environment, never in this
repository. Rollout is incomplete while the API and any systemd worker report
different `version`/`commit` values or the worker remains on the old build.

## 2. Linux `bubblewrap` sandbox prerequisites

`parcelot-scan-worker` defaults to `-sandbox=bubblewrap` (`internal/scanworker`). Hosts running isolated scan workers must satisfy:

- Linux kernel with unprivileged user namespaces enabled (`sysctl kernel.unprivileged_userns_clone=1` where applicable, AppArmor profile allowing `bwrap` if restricted on Ubuntu 24.04+/26.04+).
- `bwrap` installed in `PATH` and `parcelot-sandbox` co-located alongside `parcelot-scan-worker` (or explicit `-sandbox-bin`).
- Pinned scanner binaries installed outside `/work`: `osv-scanner` (`2.3.1`) and `syft` (`1.57.2`).
- Sandbox guarantees enforced per invocation (`internal/scanworker` + `cmd/parcelot-sandbox`):
  - Pure-Go cBPF seccomp filter (`EPERM` on `io_uring_setup`, `keyctl`, `ptrace`; architecture/x32 enforcement).
  - `--cap-drop ALL` (`CapBnd=0`), `no_new_privileges: true`.
  - Read-only `/work/input` manifest staging, bounded `noexec` tmpfs `/work` disk quota, minimal filesystem without host `/tmp`, and cgroup `MemoryMax`/`TasksMax`/`CPUQuota` bounds.

Verification command on a worker host:

```bash
GOTMPDIR=$PWD/.cache/go-tmp GOCACHE=$HOME/.cache/go-build go test -v ./internal/scanworker -run TestSandbox
```

## 3. PostgreSQL backup, restore & schema migrations

### Embedded `goose` migrations

- Migrations (`migrations/*.sql`) are embedded in `parcelot-api` (`migrations.FS`) and applied forward-only at API startup (`store.Migrate`).
- Never edit previously shipped migration files or run down migrations in production. Take a logical backup **before** upgrading `parcelot-api` across schema releases.
- Migration `0064` narrows the cluster workload unique key to the exact five-column legacy constraint and preserves unrelated unique constraints. Its downgrade aborts before changing constraints or rows with `cannot downgrade migration 0064` when a workload identity has rows in multiple namespaces; resolve those duplicate namespace rows first, because the downgrade never deletes data.

### Online backup (`pg_dump`)

```bash
pg_dump \
  --format=custom \
  --compress=6 \
  --no-owner \
  --no-acl \
  --file="parcelot-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$DATABASE_URL"
```

### Verified restore drill (`pg_restore`)

Restore into a clean target database before restarting `parcelot-api` (so embedded `goose` reconciles any newer binary migrations cleanly):

```bash
createdb -h "$PGHOST" -U parcelot parcelot_restore
pg_restore \
  --dbname="postgres://parcelot:${PGPASSWORD}@${PGHOST}:5432/parcelot_restore?sslmode=require" \
  --clean \
  --if-exists \
  --no-owner \
  --no-acl \
  --exit-on-error \
  parcelot-YYYYMMDDTHHMMSSZ.dump
```

Also back up external `PARCELOT_ARTIFACT_DIR` storage (when using local `control-plane` persistence) or enable S3 versioning/replication on `PARCELOT_ARTIFACT_S3_BUCKET` (when using `PARCELOT_ARTIFACT_STORAGE=object-store`) on the same snapshot window so immutable SHA-256 artifact references remain consistent with `scan_artifacts` rows.

### S3-compatible object-store artifacts & zero-downtime migration

- Configure S3-compatible persistence (`MinIO`, AWS S3, Ceph RGW, Garage, RustFS) with:
  - `PARCELOT_ARTIFACT_STORAGE=object-store`
  - `PARCELOT_ARTIFACT_S3_ENDPOINT=https://s3.example.invalid` (outside `PARCELOT_ENV=development`, plain `http://` fails closed unless `PARCELOT_ARTIFACT_S3_ALLOW_INSECURE_HTTP=true`)
  - `PARCELOT_ARTIFACT_S3_BUCKET`, `PARCELOT_ARTIFACT_S3_REGION` (default `us-east-1`), `PARCELOT_ARTIFACT_S3_ACCESS_KEY_ID`, `PARCELOT_ARTIFACT_S3_SECRET_ACCESS_KEY`, optional `PARCELOT_ARTIFACT_S3_SESSION_TOKEN` and `PARCELOT_ARTIFACT_S3_KEY_PREFIX`, and `PARCELOT_ARTIFACT_S3_PATH_STYLE` (`true` default for S3-compatible hosts; `false` for AWS virtual-hosted buckets).
- **Least-privilege IAM**: restrict the bucket/prefix policy to `s3:GetObject`, `s3:PutObject`, `s3:HeadObject` (`s3:ListBucket` on prefix only); delete/bucket-admin permissions are never needed or used by `parcelot-api`. Never issue S3 credentials or presigned URLs to isolated workers.
- **Zero-downtime migration from `PARCELOT_ARTIFACT_DIR`**: leave `PARCELOT_ARTIFACT_DIR` mounted while switching `PARCELOT_ARTIFACT_STORAGE=object-store` and setting `PARCELOT_ARTIFACT_S3_*`. New scan artifacts and SBOM imports write to `object-store`, while existing `control-plane` references continue streaming and digest-verifying from `PARCELOT_ARTIFACT_DIR` until all historical rows are retained or synced to S3 under `orgs/<org_id>/...` and updated in DB. Once no `control-plane` rows remain needed, unset `PARCELOT_ARTIFACT_DIR` for stateless `parcelot-api` pods.

## 3a. Runtime settings and managed ENV

Bootstrap values stay ENV-only (`PARCELOT_ENV`, `PARCELOT_DATABASE_URL`,
`PARCELOT_SECRET_KEY`, `PARCELOT_HTTP_ADDR`, `PARCELOT_WEB_DIR`,
`PARCELOT_BOOTSTRAP_*`, and the managed ENV file paths). Every other runtime
setting is in the typed registry and can be managed from Settings -> Runtime,
`parcelot settings list|get|set|unset|sync|diff|schema`, or MCP actions.

- Run `parcelot settings set --values '{"session.ttl":"48h"}' --dry-run`
  for a local preview. To validate on the server without saving, replace
  `--dry-run` with `--dry_run --yes`. To persist, use `--yes` alone.
  For secrets use the console or pass a JSON body through `--body-file -`
  on standard input to keep values out of the command history.
- The database URL is bootstrap-only. Settings reads hide it, including
  credentials. The managed files and their backups can contain plaintext
  secrets. Keep them accessible only to the service account.
- Persisted overrides live in `instance_settings` (migration `0081`) and win
  over ENV; secret values are sealed with `PARCELOT_SECRET_KEY` and never
  returned.
- Set `PARCELOT_ENV_FILE` (default `/etc/parcelot/api.env`) and optionally
  `PARCELOT_WORKERS_ENV_FILE`. Writes preserve comments/order/unmanaged keys,
  refuse symlinks, use mode `0600`, keep up to three timestamped backups and
  report drift; startup repairs the managed file from persisted overrides.
- Restart-required settings mark `restart_required`; `offline.mode` and
  `auto.sync.intelligence` are hot-reloadable.
- BYO-key connectors live under Integrations -> Connectors; disconnecting
  deletes tenant-local stored items immediately.

## 4. Secret & credential rotation

1. **Application encryption key (`PARCELOT_SECRET_KEY`)**: encrypts stored GitHub App private keys and OAuth/integration secrets via AES-256-GCM (`internal/secrets`). Rotate carefully during maintenance windows after re-encrypting stored `github_apps` and `connections` secrets or re-connecting installations.
2. **Operator/CI API tokens (`parcelot_...`)**: create replacement tokens in `/settings` (scoped `read`, `write`, or `admin`), deploy updated CI/`parcelot-mcp` configs, then revoke superseded tokens (`DELETE /api/v1/auth/tokens/:id`).
3. **Scan & update worker tokens (`parcelot_scanworker_...`, `parcelot_updateworker_...`)**: register a new named worker, roll the worker fleet configuration, verify heartbeats online, then disable the retiring worker (`POST /api/v1/scan-workers/:id/disable` or `POST /api/v1/update-workers/:id/disable`).
4. **GitHub App webhook secret & private key**: rotate in GitHub App settings, then re-register the app with the new PEM and webhook secret (`POST /api/v1/github-app/register`, or `parcelot github-app connect --app-id ... --pem-file ... --webhook-secret-file ...`; direct registration can also read `PARCELOT_GITHUB_WEBHOOK_SECRET`). Registration refreshes the sealed credentials and clears the in-memory App and webhook-secret caches so HMAC-SHA256 verification continues without dropping events.
5. **Notification signing secrets**: webhook/Slack destinations support per-destination signing secret rotation from `/notifications` without downtime.

## 5. Health, queues & dead-letter monitoring

- **Liveness / readiness / Prometheus metrics**:
  - `GET /healthz`: unauthenticated process health (`{"ok":true}`).
  - `GET /readyz`: database readiness check (exclude unready instances from load balancers).
  - `GET /api/v1/meta`: build version and API surface verification.
  - `GET /metrics`: Prometheus `0.0.4` runtime HTTP, job, OTLP exporter, and live PostgreSQL operational gauges. In production, set `PARCELOT_METRICS_TOKEN` for scraper `Authorization: Bearer` authentication; without a token, `/metrics` fails closed (`401`/`403`) unless called by an org admin/owner session or `admin`-scoped token.
- **OpenTelemetry OTLP/HTTP trace export (Maple-compatible)**:
  - Set `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`), `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf` (or `http/json`; gRPC is unsupported), `OTEL_SERVICE_NAME=parcelot-api`, `OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<ingest-key>`, and optional `PARCELOT_OTEL_SAMPLE_RATIO` (`0.0`-`1.0`).
  - W3C `traceparent` headers propagate across HTTP requests, background `jobs.Runner` executions, and isolated worker API calls; runtime export health is visible at `GET /api/v1/observability/status` and `/jobs` without exposing secrets.
- **Control-plane job queues (`/jobs` & `internal/jobs`)**:
  - Watch for recurring failures or exhausted retry attempts (`status = failed`) on `github.sync`, `repository.inventory`, `project.scan.schedule`, `project.scan.push`, and `notification.deliver`.
  - Inspect terminal failure messages in `/jobs`; transient GitHub rate limits or unreachable endpoints retry automatically up to bounded `max_attempts`.
- **Scan & update worker leases & HA rolling upgrades (`/jobs`, `/scans`, `/updates`)**:
  - Control-plane HA replicas coordinate via `PARCELOT_INSTANCE_ID`, `PARCELOT_REGION` (optional lowercase slug), `PARCELOT_JOB_CONCURRENCY` (1–32), `PARCELOT_JOB_LEASE_TTL` (10s–30m, default 2m), `PARCELOT_SCHEDULER_LEASE_TTL` (3s–5m, default 15s), and `PARCELOT_WORKER_STALE_AFTER` (15s–30m, default 90s). Active scheduler leadership, per-pool capacity (`parcelot_worker_pool_capacity`), active runs (`parcelot_worker_pool_active_runs`), queued demand (`parcelot_worker_pool_queued_scans`), and `parcelot_scheduler_is_leader` are exposed via `GET /api/v1/fleet/status`, `GET /api/v1/observability/status`, `/metrics`, and `/jobs`.
  - Workers register with `pool` (default `default`), optional `region`, and `max_concurrency` (1–16; match `PARCELOT_SCAN_WORKER_CONCURRENCY` on `parcelot-scan-worker`). For zero-disruption rolling upgrades or maintenance, drain a scan worker (`POST /api/v1/scan-workers/:id/drain` or Drain in `/jobs`) so in-flight runs finish with valid heartbeats while new claims stop, then upgrade and re-enable (`POST /api/v1/scan-workers/:id/enable`).
  - Monitor worker `last_seen_at` timestamps and stale/expired run leases; expired leases automatically requeue bounded attempts or mark runs failed without leaving ghost locks, and stale online workers transition to `offline` after `PARCELOT_WORKER_STALE_AFTER`.
  - Cancelled runs signal cancellation on the worker's next `/heartbeat` call and forbid result acceptance after cancellation.
- **Notification dead-letter deliveries (`/notifications`)**:
  - Failed webhook/Slack deliveries persist attempt counts, HTTP status, and error details; use `/notifications` destination test delivery to validate connectivity after endpoint recovery.
- **Vulnerability intelligence freshness (`/intelligence`)**:
  - Track `last_synced_at` and sync errors across CISA KEV, FIRST EPSS, OSV, GHSA, NVD, RustSec, Go Vulnerability DB, OpenSSF Malicious Packages, optional community research mirrors (`PARCELOT_INTEL_*` URL overrides plus optional `PARCELOT_INTEL_RESEARCH_URL` / `PARCELOT_INTEL_RESEARCH_TOKEN`), and security-news feeds. Manage organization feeds directly in **Intelligence -> News feeds** (one-click recommended presets, publisher homepage or direct RSS/Atom URL discovery with preview, pause/resume, edit, delete; up to 24 custom feeds, hourly refresh). `PARCELOT_INTEL_NEWS_FEEDS` (JSON map of lowercase slugs to public HTTPS RSS/Atom URLs, up to 16) remains available for deployment-managed feeds and appears read-only in the console.
  - A failed refresh preserves the previous mirror. NVD windows that return fewer CVEs than `totalResults` fail closed with `NVD window is incomplete` instead of replacing a complete mirror with partial coverage; set `PARCELOT_INTEL_NVD_API_KEY` to reduce page spacing from 6s to 1s for the full 119-day window. News headlines match packages only through explicit CVE/GHSA IDs in the title, categories, or summary; linked articles are never fetched.
  - If a connected GitHub App reports missing Check Run access (`PR checks need write access` in Integrations or `github_checks_permission` when publishing a gate), set Checks to read and write in the App settings, approve the installation update, then click **Recheck access** (`POST /api/v1/github-app/reconcile`). Reconcile refreshes the stored installation permissions.
- **Organization, team & repository ACLs (`/settings`, migration [`migrations/0027_teams_and_acls.sql`](../../migrations/0027_teams_and_acls.sql))**:
  - Organization roles follow `owner > admin > member`; admins/owners retain org-wide authority and can create organization members, manage teams, and grant team permissions (`read`, `triage`, `maintain`), while sole-owner demotion is blocked (`409`).
  - Repositories without rows in `team_project_grants` remain accessible to organization members under default member triage semantics; once one or more team grants exist on a repository, non-admin access requires membership in a team holding the required `read` (view/exports), `triage` (risk-acceptance proposals), or `maintain` (scans/update plans/remediation/VEX overrides) permission across both repository routes and org-wide list/portfolio rollups.

## 6. Environment variable reference (production)

All variables are validated at startup in `internal/config`; invalid values
fail closed. Key production variables:

| Variable | Required / default | Notes |
| --- | --- | --- |
| `PARCELOT_ENV` | `production` | Non-development rejects default secrets and requires explicit `PARCELOT_ALLOWED_ORIGINS` unless derivable from `PARCELOT_PUBLIC_URL`. |
| `PARCELOT_DATABASE_URL`, `PARCELOT_DB_MAX_CONNS` | required; pool default 16, clamped 4..64 | Size pool per replica: `replicas x PARCELOT_DB_MAX_CONNS` must stay under PostgreSQL `max_connections` (minus admin headroom). See [performance.md](performance.md). |
| `PARCELOT_SECRET_KEY` | required, exactly 32 bytes | AES-256-GCM for provider/SSO/registry/notification secrets. Rotation requires re-encryption window (section 4). |
| `PARCELOT_PUBLIC_URL`, `PARCELOT_ALLOWED_ORIGINS` | required in prod | Public base URL for webhooks/OIDC redirects; origins default to the public URL outside development. |
| `PARCELOT_LANDING_URL` | optional | Separate landing host (for example `https://parcelot.example` with the app on `https://parcelot-app.example`). Requests to that host serve the landing page at `/`, keep `/docs` and assets, and redirect other GET paths to `PARCELOT_PUBLIC_URL`; API routes stay reachable on both hosts. |
| `PARCELOT_BOOTSTRAP_*` | required in prod | First admin email/password/org; password >= 12 chars, non-default, in production. |
| `PARCELOT_HTTP_ADDR`, `PARCELOT_WEB_DIR` | `:18080`; embedded SPA | Bootstrap-only; not writable through runtime settings. |
| `PARCELOT_ENV_FILE`, `PARCELOT_WORKERS_ENV_FILE` | `/etc/parcelot/api.env`; workers optional | Managed ENV targets for runtime settings writeback (flock, 0600 atomic write, drift/sync, backups). Bootstrap-only paths; see section 3a. |
| `PARCELOT_OFFLINE_MODE` | `false` | Hard egress guard across API, CLI, workers, providers, mirrors, notifications, and telemetry; blocks public HTTP(S) destinations while preserving loopback/private control-plane paths. Exposed in `/meta` and `/system/autonomy`. |
| `PARCELOT_SESSION_TTL` | 14d default | Cookie session lifetime; sessions are inventoried/revocable (0046). OIDC providers are configured in-DB (Settings -> SSO), not env vars. See [enterprise.md](enterprise.md). |
| `PARCELOT_JOB_CONCURRENCY` (1-32), `PARCELOT_JOB_LEASE_TTL` (10s-30m), `PARCELOT_SCHEDULER_LEASE_TTL` (3s-5m), `PARCELOT_WORKER_STALE_AFTER` (15s-30m), `PARCELOT_INSTANCE_ID`, `PARCELOT_REGION`, `PARCELOT_JOB_POLL_INTERVAL` | HA coordination | `LISTEN`/`NOTIFY` wakeup makes poll interval a fallback only. |
| `PARCELOT_OSV_MIRROR_ECOSYSTEMS`, `PARCELOT_OSV_MIRROR_URL`, `PARCELOT_OSV_MIRROR_INTERVAL`, `PARCELOT_OSV_MIRROR_FULL_REFRESH` | mirror off when ecosystems empty | Local streaming OSV mirror (0043). `POST /api/v1/intelligence/osv-mirror/bootstrap` starts a one-shot sync; under `PARCELOT_OFFLINE_MODE` only a `file://` mirror is accepted. See [performance.md](performance.md). |
| `PARCELOT_INTEL_*_URL`, `PARCELOT_INTEL_GHSA_TOKEN`, `PARCELOT_INTEL_NVD_API_KEY`, `PARCELOT_INTEL_RESEARCH_URL`/`TOKEN`, `PARCELOT_INTEL_NEWS_FEEDS`, `PARCELOT_AUTO_SYNC_INTELLIGENCE` | mirrors optional | Upstream overrides for offline setups; credentials are sent only to their own upstream. `PARCELOT_INTEL_NEWS_FEEDS` is a JSON map of 1-16 lowercase slugs to public HTTPS RSS/Atom URLs (no credentials, queries, or fragments; refreshed hourly). Admin `POST /api/v1/airgap/export` and multipart `POST /api/v1/airgap/import` move signed OSV mirror bundles (import verifies signature and digests before upsert). |
| `PARCELOT_NPM_REGISTRY_URL`, `PARCELOT_PYPI_URL`, `PARCELOT_GO_PROXY_URL`, `PARCELOT_CRATES_IO_URL`, `PARCELOT_RUBYGEMS_URL`, `PARCELOT_PACKAGIST_URL`, `PARCELOT_NUGET_URL`, `PARCELOT_PUB_URL`, `PARCELOT_MAVEN_URL`, `PARCELOT_EOL_API_URL` | public defaults | Private mirror base URLs for release-age lookups and EOL data; plain HTTP only for loopback/private hosts, URL credentials rejected. |
| `PARCELOT_ARTIFACT_STORAGE`, `PARCELOT_ARTIFACT_DIR`, `PARCELOT_ARTIFACT_S3_*` | `control-plane` default | `object-store` requires endpoint/bucket/region/keys; HTTPS enforced outside development. |
| `PARCELOT_SIEM_FLUSH_INTERVAL` | `5m` default | HA leader-fenced periodic flush cadence for enabled SIEM sinks (`0` disables scheduled flushes). |
| `PARCELOT_METRICS_TOKEN` | recommended | Bearer for `/metrics`; without it, prod scrape is admin/session-gated. |
| `OTEL_EXPORTER_OTLP_*`, `PARCELOT_OTEL_SAMPLE_RATIO`, `PARCELOT_OTEL_FLUSH_INTERVAL` | optional | OTLP/HTTP tracing (protobuf or JSON; gRPC unsupported). |
| `SENTRY_DSN`, `PARCELOT_SENTRY_CONNECT_ORIGIN` | optional (disabled when unset) | Opt-in Sentry envelope delivery (`internal/telemetry/sentry.go`). |
| `PARCELOT_SCAN_WORKER_*`, `PARCELOT_UPDATE_WORKER_*`, `PARCELOT_AGENT_WORKER_*` | per-worker hosts | Server URL, pool token, concurrency, `ALLOW_APPLY=false` defaults. See [workers.md](workers.md). |
| `PARCELOT_MCP_ENABLE_WRITE` | `false` | Exposes the 7 MCP write tools (still scope-gated server-side). |
| `PARCELOT_MODULE_TRUSTED_KEYS` | empty | Comma-separated base64 Ed25519 public keys trusted to sign `parcelot.module.v1` archives. Empty disables module installs. |

## 7. Security posture (summary)

- Workers hold no PostgreSQL or long-lived provider credentials; they
  receive short-lived brokered tokens per lease, auto-revoked on
  completion/cancel/expiry.
- All stored secrets are AES-256-GCM sealed with `PARCELOT_SECRET_KEY`;
  API responses expose redacted/scheme-host-only forms.
- Production containers run read-only filesystems with dropped
  capabilities; systemd units add `NoNewPrivileges`, `PrivateTmp`,
  `ProtectSystem=strict`, `ProtectHome`.
- OIDC SSO is PKCE with single-use state; JIT/group mapping is admin
  configured (0046). Audit events record auth, token, provider, policy,
  and admin actions; export via `GET /api/v1/audit-events?format=csv`.
- Full detail: [docs/development/security.md](../development/security.md)
  and [enterprise.md](enterprise.md).
