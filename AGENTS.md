# Parcelot agent notes

Parcelot is a self-hosted dependency-security control plane (Go/Gin/PostgreSQL,
React console). Build `2.4.0`, migrations `0001`..`0095`.

**Building the product? Follow [docs/development/autonomous-loop.md](docs/development/autonomous-loop.md).**
Tasks: [roadmap](docs/product/roadmap.md). Status:
[execution-state.json](docs/development/execution-state.json). UI:
[visual-system.md](docs/product/visual-system.md).

**Names.** The product is Parcelot. Say "Parcelot" in anything a person reads. The
repository and Go module are `parcelot`; sources, binaries, environment variables,
contracts, rule ids, tokens, headers, metrics, storage and docs all use Parcelot
names. Historical migration SQL is immutable and may contain earlier branding; do
not reintroduce old identifiers in new code or docs.

## Architecture (8 binaries)

- `cmd/parcelot-api` - control plane: HTTP API, embedded SPA, auth/OIDC SSO,
  provider connections, PostgreSQL job queue (`LISTEN`/`NOTIFY` wakeup, lease
  fencing), orchestration. Executes **no** scanner/updater/agent code.
- `cmd/parcelot` - dual-mode CLI (`parcelot ci scan` standalone or `--upload`,
  `parcelot connect` device auth, `parcelot airgap keygen|export|verify|import`
  Ed25519-signed offline bundles).
- `cmd/parcelot-scan-worker` + `cmd/parcelot-sandbox` - leased pinned-scanner runs
  (OSV-Scanner, Syft, Grype, Trivy) under the default rootless `bubblewrap`
  backend (seccomp, zero capabilities, cgroup limits), including
  digest-pinned container-image scans (`TargetContainerImage`: offline
  `oci-archive:` vs `controlled-egress` remote pull).
- `cmd/parcelot-update-worker` - isolated Renovate `parcelot.update.v1` plan/apply
  (ADR 0002; MIT worker code, `AllowApply=false` default) plus the MIT
  `lockfile-regen` engine (`POST /projects/:id/updates/security-fix`).
- `cmd/parcelot-agent-worker` - isolated remediation agents (`parcelot.agent.v1`,
  `command`/`claude-code`/`codex` adapters, propose-first).
- `cmd/parcelot-sensor` - optional strictly passive network metadata analyzer (ARP/DHCP/DNS/IPv6-RA) and read-only Linux `dpkg`/`apk` host inventory collector (zero Postgres credentials, zero packet injection).
- `cmd/parcelot-mcp` + `POST /api/v1/mcp` - MCP server over stdio and
  streamable HTTP: 27 task-shaped tools (20 read-only + 7 opt-in write,
  preview-first with `confirm=true`) and 54 callable legacy aliases for one
  release. See [docs/mcp.md](docs/mcp.md), [docs/cli.md](docs/cli.md) and the
  generated [docs/api-coverage.md](docs/api-coverage.md).

Workers authenticate with per-pool scoped tokens, hold no PostgreSQL
credentials, and pull leases/materialization/credentials over HTTPS.

## Verification

- Backend: `just backend-test` (`go test ./...`, `go vet ./...`)
- Backend build (all 7 binaries, `internal/buildinfo` ldflags): `just backend-build`
- DB-backed tests: `just backend-dbtest` (`-race -tags=dbtest`, isolated
  `parcelot_dbtest` database on the Compose Postgres; never the dev database)
- Frontend: `just web-test` (`pnpm typecheck`, `pnpm lint`, `pnpm build`)
- Full local verification: `just test`; deep gate: `./scripts/verify`
  (`--runtime` adds sandbox probes + live API/worker proofs)
- Start PostgreSQL: `just compose-up`; run API: `just api`; web: `just web`

Go commands use `GOTMPDIR=$PWD/.cache/go-tmp` and `GOCACHE=$HOME/.cache/go-build`
as encoded in `justfile` to keep temp build directories inside the workspace cache.

## Current constraints

- No fake scan results, fake repository connections, or dead action buttons.
- Parcelot must remain independently installable; its control plane, domain
  model, and deployment stay self-contained with no runtime dependency on
  another project's control plane.
- Scanner/update/agent execution runs **only** in the isolated external
  workers above. The control-plane job runner executes trusted orchestration
  jobs only (sync, inventory, scheduling, notifications, intelligence sync).
- Every schema change is a new goose migration (`0001`..`0095` shipped);
  SAML 2.0 SP, SCIM 2.0 provisioning, and SIEM audit streaming shipped in
  migration `0051` (`docs/operations/enterprise.md`), runtime settings in `0081`
  (`docs/architecture/configuration-contract.md`), signed intelligence snapshots
  in `0078`, mitigation rules in `0079`, and BYO connectors in `0080`; never
  edit an applied migration.
- Docs-only lanes: edit markdown/JSON only - zero Go/TypeScript/CSS changes.
