# Workers: deploying & scaling the isolated executors

Parcelot runs untrusted execution in three external workers. The control plane
(`parcelot-api`) never executes scanner, updater, or agent code; workers hold
no PostgreSQL credentials and pull leases, materialization, and short-lived
brokered credentials over HTTPS with per-pool scoped tokens.

| Worker | Binary | Lease API | Default apply gate |
| --- | --- | --- | --- |
| Scan | `parcelot-scan-worker` (+ `parcelot-sandbox`) | `/api/v1/scan-worker/*` (`parcelot_scanworker_...`) | n/a (read-only brokered tokens) |
| Update | `parcelot-update-worker` | `/api/v1/update-worker/*` (`parcelot_updateworker_...`) | `ALLOW_APPLY=false` |
| Agent | `parcelot-agent-worker` | `/api/v1/agent-worker/*` (`parcelot_agentworker_...`) | `ALLOW_APPLY=false`, propose-first |

## Compose (`--profile scan-worker|update-worker|agent-worker`)

The Compose files use **per-worker profiles** (there is no single
`workers` profile). Run the full fleet with:

```sh
docker compose -f deployments/docker-compose.yml \
  -f deployments/docker-compose.prod.yml \
  --profile scan-worker --profile update-worker --profile agent-worker \
  up -d
```

Each profile starts only its service (`deployments/scan-worker.Dockerfile`,
[`deployments/update-worker.Dockerfile`](../../deployments/update-worker.Dockerfile), [`deployments/agent-worker.Dockerfile`](../../deployments/agent-worker.Dockerfile)). Required env per
worker (see `deployments/docker-compose*.yml`):

- `PARCELOT_<KIND>_WORKER_SERVER` (default `http://api:8080` in Compose),
  `PARCELOT_<KIND>_WORKER_TOKEN` (mint in Settings -> Workers; never reuse
  across kinds or pools).
- Update worker only: `PARCELOT_UPDATE_WORKER_RENOVATE` (binary name inside
  the container, default `renovate`), `PARCELOT_UPDATE_WORKER_WORK_DIR=/work`,
  `PARCELOT_UPDATE_WORKER_ALLOW_APPLY=false` (keep false until approval flow
  is exercised deliberately).
- Scan worker only: `PARCELOT_SCAN_WORKER_CONCURRENCY` (1-16 slots, must match
  the registered `max_concurrency`).

Scale by launching more worker processes/containers with distinct tokens
in the same `pool` (default `default`) - claiming is capability- and
pool-aware, and `/api/v1/fleet/status` reports capacity/demand per pool.

## systemd fleet

`deployments/systemd/` ships units for the API and all three workers:

```sh
install -m644 deployments/systemd/parcelot-*.service /etc/systemd/system/
# /etc/parcelot/{api,scan-worker,update-worker,agent-worker}.env  (mode 0600, owned by parcelot)
systemctl daemon-reload
systemctl enable --now parcelot-api parcelot-scan-worker parcelot-update-worker parcelot-agent-worker
```

Units run as `User=parcelot` with `NoNewPrivileges`, `PrivateTmp`,
`ProtectSystem=strict`, `ProtectHome`, and `ReadWritePaths=/var/lib/parcelot/work`
(workers) / `/var/lib/parcelot` (API). Binaries install to `/usr/local/bin/`
via `just backend-build` output.

### Keeping a systemd scan worker on the control-plane release

A Docker Compose auto-update replaces the API container and any Compose worker
containers sharing `PARCELOT_VERSION`, but it cannot replace a host binary
started by `deployments/systemd/parcelot-scan-worker.service`. Use one of these
two supported ways so the scan worker never stays on an older build:

1. **Container profile (recommended when using Compose):** run the scan worker
   as part of the same production Compose stack with the same
   `PARCELOT_VERSION` (`--profile scan-worker`); the image is rebuilt and
   stamped with the release version/commit like the API. Do not also run the
   host systemd scan worker for the same pool.
2. **Host systemd verified install:** after draining the worker, install the
   matching release binaries with `scripts/install-scan-worker`. The script
   downloads the Linux release archive, verifies `SHA256SUMS`, verifies
   `parcelot-scan-worker --version` against the requested release and commit,
   and atomically replaces `parcelot-scan-worker` plus its co-located
   `parcelot-sandbox`:

```sh
# Drain the worker first (POST /api/v1/scan-workers/{id}/drain or /jobs UI).
sudo scripts/install-scan-worker --api-url https://parcelot.example.invalid
sudo systemctl restart parcelot-scan-worker
# Verify then re-enable the worker (POST /api/v1/scan-workers/{id}/enable).
parcelot-scan-worker --version
curl -fsSL https://parcelot.example.invalid/api/v1/meta
```

`--api-url` reads the API's version and commit from `/api/v1/meta` and refuses
to install a mismatched binary. You can also pin explicitly with
`--version 2.4.0 --commit <sha>`. `--dry-run` downloads and verifies without
installing; `--restart` restarts the unit after a verified install. The script
and its environment variables (`PARCELOT_VERSION`, `PARCELOT_COMMIT`,
`PARCELOT_API_URL`, `PARCELOT_INSTALL_DIR`, `PARCELOT_SCAN_WORKER_SERVICE`)
are public and contain no host-specific names or secrets.

Rollout checks on a host with a systemd scan worker:

- `/api/v1/meta` reports the intended `version` and `commit`.
- `parcelot-scan-worker --version` reports the same `version=` and a `commit=`
  matching `/api/v1/meta` (release binaries are stamped with the release
  commit, and the scan-worker image now receives the same `PARCELOT_VERSION` /
  `PARCELOT_COMMIT` build args).
- `systemctl is-active parcelot-scan-worker` is `active` and the worker shows
  `online` in `/api/v1/fleet/status` or Settings -> Workers after re-enable.
- `parcelot-sandbox` next to the worker binary came from the same archive and
  `parcelot-scan-worker --version` no longer reports the previous build.

## Scan worker isolation (`bubblewrap` + seccomp)

`parcelot-scan-worker` defaults to the enforced `bubblewrap` backend
(`cmd/parcelot-sandbox` supervisor); `development` is an explicit opt-in with
no enforcement and must never process untrusted input. The startup
preflight refuses to claim work unless present: `bwrap`,
`systemd-run --user --scope` with delegated cgroup controllers
(memory/pids/cpu), rootless user namespaces (`podman unshare`),
`slirp4netns`, `nft`, CA bundle, and the `parcelot-sandbox` binary.

Nested-container hosts (LXC/Docker-in-Docker) additionally need: the
worker's subuid/subgid range inside the outer container's uid mapping,
`loginctl enable-linger` for the `parcelot` user (user scopes), and
`ProtectHome=false` on the unit (the user bus breaks under `ProtectHome`).
Bubblewrap ≥0.12 also requires a writable
`/proc/sys/user/max_user_namespaces`; where the outer runtime masks it
read-only, `parcelot-sandbox` bind-mounts a writable copy carrying the live
value inside its private mount namespace and drops bwrap's
`--disable-userns`/`--assert-userns-disabled` flags only in that case
(bwrap 0.12 otherwise checks the sysctl after mounting its own `/proc`,
where the bind is covered). No-op on normal hosts.

Per run it enforces: rootless user+network namespace, default-drop `nft`
egress with a CONNECT-only allowlist proxy for `api.osv.dev`
(`controlled-egress`) or no uplink (`none`/`artifact-only`), pure-Go cBPF
seccomp (`EPERM` on `ptrace`/`bpf`/`io_uring`/`userfaultfd`/`mount`/
`unshare`/`keyctl`, x32 killed on amd64), `--cap-drop ALL` (`CapBnd=0`),
`no_new_privileges`, read-only `/work/input`, size-bounded `noexec` tmpfs
`/work`, minimal root (`scanbin`/`etc`/`work`/`proc`/`dev` only), and
cgroup `MemoryMax`/`TasksMax`/`CPUQuota` with OOM detection
(`scanner_oom_killed`, never mistaken for "vulnerabilities found").
Pinned engines: OSV-Scanner 2.3.1, Syft 1.57.2, Grype 0.122.1,
Trivy 0.76.2 (exact version + config-digest checks before every run).

Offline engine data (Grype/Trivy DBs) is provisioned outside scans and
mounted read-only at `/engine-data`:

```sh
scripts/ensure-osv-scanner scripts/ensure-syft scripts/ensure-grype scripts/ensure-trivy
scripts/ensure-grype-db   # re-run within Grype's 120h freshness window
scripts/ensure-trivy-db
```

Residual boundaries are documented in
[docs/architecture/scan-worker.md](../architecture/scan-worker.md)
(denylist seccomp, tmpfs/memory coupling, Linux rootless prerequisites,
single-host non-VM boundary).

## Container image scans

Registry scan requests target `TargetContainerImage` envelopes
(`internal/scancontract`) pinned to immutable `sha256:` digests recorded in
`registry_image_digests` (migration `0050`):

- **Offline**: `oci-archive:<tar>` — Trivy/Grype/Syft scan a local OCI archive
  with no egress (`none`/`artifact-only` network policies).
- **Remote**: `controlled-egress` pull of `<image>@sha256:<digest>` with the
  image host in `AllowedEgress`; floating tags are rejected.

Private registries: when the connection carries a secret, the queued scan's
isolation policy becomes `brokered-read-only` and the claiming worker
exchanges its lease for short-lived credentials via
`POST /scan-worker/runs/:id/registry-credential` (migration `0055` grants
table; Docker Hub also allows `auth.docker.io` egress for the token
endpoint). The decrypted secret transits only in that response, is passed
to the scanner as engine env (`TRIVY_USERNAME/PASSWORD`,
`GRYPE_REGISTRY_AUTH_*`, `SYFT_REGISTRY_AUTH_*`) inside the sandbox, is
never persisted or logged, and is revoked
(`.../registry-credential/revoke`) when the scan finishes. Connections
without a secret pull anonymously as before.

## Engine version probe caching & streamed spooling

- Pinned-engine version probes are cached per engine path
  (`internal/scanworker/engine.go`, `cachedEngineVersion`): the
  exact-version check runs once per worker process per engine binary instead
  of re-probing before every run — a version mismatch still fails closed on
  first use.
- Repository/materialization archives stream through bounded on-disk spools
  (`internal/api/scan_materialization.go`, [`internal/api/handlers_scan_start.go`](../../internal/api/handlers_scan_start.go)):
  deterministic tars are written to a temp spool while hashing, then streamed
  to artifact storage / the worker — large archives never sit fully in memory.

## Update & agent workers

- Update worker runs the external Renovate binary under
  `parcelot.update.v1`: credential-free `plan` always; `apply` only after
  admin approval of the exact plan digest, with sanitized config
  (`automerge: false`, hooks disabled) and a short-lived brokered
  PR-write token. Opt-in hardened image:
  `deployments/docker-compose.update-worker.yml` +
  `deployments/update-worker.Dockerfile` (ADR 0002 legal separation).
- **MIT `lockfile-regen` engine** (`internal/updateworker/lockfile_regen.go`,
  migration `0048`): the same worker can run the MIT lockfile-regen engine
  (`engine_name = 'lockfile-regen'`) instead of Renovate. It patches the
  manifest, then regenerates the lockfile with install scripts disabled:
  `npm install --package-lock-only --ignore-scripts`,
  `pnpm install --lockfile-only --ignore-scripts`,
  `yarn install --mode=update-lockfile`, `bun install --lockfile-only`,
  `go get <mod>@<version>` + `go mod tidy`,
  `cargo update -p <crate> --precise <version>`, `uv lock`,
  `poetry lock --no-update`, `pdm lock`, `pipenv lock`,
  `bundle lock --update` (Bundler),
  `composer update --with-dependencies --no-install --no-scripts` (Composer),
  `dotnet restore --force-evaluate` (NuGet) and `dart pub upgrade` (Pub).
  Apply pushes the regenerated branch and opens a **draft** pull request
  titled `parcelot: lockfile-regen security fix` via the GitHub API, so
  automated fix branches never request review by default. Lockfile-regen
  apply currently targets github.com only (clone URL and PR API); other
  forges use the Renovate engine or the provider write path. Queued via
  `POST /api/v1/projects/:id/updates/security-fix`;
  `AllowApply=false` remains the default (`PARCELOT_UPDATE_WORKER_ALLOW_APPLY`),
  so apply still requires deliberate operator enablement plus approval.
  Fixture proof with real git and real HTTP lives in
  `internal/updateworker/lockfile_regen_fixture_test.go`.
- Agent worker runs `command`/`claude-code`/`codex` adapters in fresh
  mode-0700 workspaces (`parcelot.agent.v1`): propose phase has zero
  credentials; apply requires digest-pinned human approval and mints
  task-scoped `brokered-pr-write` grants, auto-revoked on completion.

## Offline scanner / OSV mirror setups

- Set `PARCELOT_OFFLINE_MODE=true` to block public outbound HTTP(S) dials
  from API, CLI, and worker processes while keeping control-plane and
  loopback/private endpoints reachable.
- Scan workers with `artifact-only`/`none` network policy need no egress:
  provision engine DBs (`ensure-grype-db`, `ensure-trivy-db`) and let the
  control plane auto-sync intelligence mirrors, or point
  `PARCELOT_OSV_MIRROR_URL` at a local/file mirror and enable
  `PARCELOT_OSV_MIRROR_ECOSYSTEMS` so quick scans match locally. Trigger a
  one-shot local mirror sync with `POST /api/v1/intelligence/osv-mirror/bootstrap`.
- Runtime settings managed ENV: `PARCELOT_ENV_FILE` (default
  `/etc/parcelot/api.env`) and optional `PARCELOT_WORKERS_ENV_FILE` are
  reconciled from persisted Settings -> Runtime / CLI / MCP overrides with
  atomic mode-0600 writes, drift detection and backups. Bootstrap values stay
  ENV-only; see [production-runbook.md](production-runbook.md) section 3a.
- Air-gap bundles ship as `parcelot airgap keygen|export|verify|import`,
  creating, verifying, and importing Ed25519-signed `.tar.gz` bundles
  (`internal/airgap`) for disconnected scanner/intelligence data transfer.
  Operators can also call admin `POST /api/v1/airgap/export` and multipart
  `POST /api/v1/airgap/import` on the control plane; import verifies the outer
  bundle signature, the inner `parcelot.intel.snapshot.v1` manifest signature,
  and every payload digest before upserting OSV records; exported/applied
  snapshot ids attach to reports and findings.
  Mirror the OSV export (`fileSource` in `internal/osvmirror/source.go`) and
  vendor pinned scanner binaries with `scripts/ensure-*` inside the bundle
  source directory. See [ci-cd.md](../integrations/ci-cd.md).

## Draining & upgrades

Drain a worker (Settings/Jobs UI or
`POST /api/v1/scan-workers/{id}/drain`) so in-flight leases finish with
heartbeats while new claims stop, upgrade binaries, then re-enable.
Expired leases requeue bounded attempts automatically; cancelled runs
cannot submit results after cancellation.

## Module scans

Scan workers that should claim `scan_type=module` requests must be registered with `module` in `capabilities.scan_types`. Module archives are verified and digest-pinned by the control plane; the worker derives sandbox network/write policy from the signed manifest and executes only inside `parcelot-sandbox`. See [modules.md](../architecture/modules.md).

## Package detonation scans

Scan workers that should claim `scan_type=package-detonation` requests opt in with `PARCELOT_SCAN_WORKER_DETONATION_ENABLED=true` and `PARCELOT_SCAN_WORKER_DETONATION_SIGNING_KEY` (base64 Ed25519 private key), and must be registered with `package-detonation` in `capabilities.scan_types` plus the matching base64 `capabilities.detonation_public_key`. Disabled workers fail detonation work closed. The worker extracts the pinned package archive only inside the disposable bubblewrap sandbox (`parcelot-sandbox --detonation-runtime`), runs package-declared install hooks with no egress by default (or the explicit `controlled-egress` allowlist), enforces cgroup/tmpfs quotas, and signs the `parcelot.detonation.v1` behavioral report. Results are labelled behavioral evidence and are never sole block authority. See [detonation.md](../architecture/detonation.md).
