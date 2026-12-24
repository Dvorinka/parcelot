# Parcelot agent notes

Parcelot is a self-hosted dependency-security control plane (Go/Gin/PostgreSQL,
React console). Build `2.0.0`, migrations `0001`..`0059`.

**Building the product? Follow [docs/development/autonomous-loop.md](docs/development/autonomous-loop.md).**
Tasks: [roadmap](docs/product/roadmap.md). Status:
[execution-state.json](docs/development/execution-state.json). UI:
[visual-system.md](docs/product/visual-system.md). `docs/archive/` is history;
never plan from it.

**Names.** The product was HEXU. Say "Parcelot" in anything a person reads. The
repository and Go module are `parcelot`; packaged binaries ship as `parcelot*`
with `hexu*` aliases. `HEXU_*` environment variables, `hexu.*.v1` stored
contracts, `HEXU-*` rule ids, `hexu_*` token prefixes and applied migrations
stay as they are until the compatibility window in roadmap R-01 closes.

## Architecture (7 binaries)

- `cmd/hexu-api` - control plane: HTTP API, embedded SPA, auth/OIDC SSO,
  provider connections, PostgreSQL job queue (`LISTEN`/`NOTIFY` wakeup, lease
  fencing), orchestration. Executes **no** scanner/updater/agent code.
- `cmd/hexu` - dual-mode CLI (`parcelot ci scan` standalone or `--upload`,
  `parcelot connect` device auth, `parcelot airgap keygen|export|verify|import`
  Ed25519-signed offline bundles).
- `cmd/hexu-scan-worker` + `cmd/hexu-sandbox` - leased pinned-scanner runs
  (OSV-Scanner, Syft, Grype, Trivy) under the default rootless `bubblewrap`
  backend (seccomp, zero capabilities, cgroup limits), including
  digest-pinned container-image scans (`TargetContainerImage`: offline
  `oci-archive:` vs `controlled-egress` remote pull).
- `cmd/hexu-update-worker` - isolated Renovate `hexu.update.v1` plan/apply
  (ADR 0002; MIT worker code, `AllowApply=false` default) plus the MIT
  `lockfile-regen` engine (`POST /projects/:id/updates/security-fix`).
- `cmd/hexu-agent-worker` - isolated remediation agents (`hexu.agent.v1`,
  `command`/`claude-code`/`codex` adapters, propose-first).
- `cmd/hexu-mcp` - stdio MCP server: 52 tools (45 read-only + 7 opt-in write
  behind `PARCELOT_MCP_ENABLE_WRITE=true`). See
  [docs/integrations/mcp.md](docs/integrations/mcp.md).

Workers authenticate with per-pool scoped tokens, hold no PostgreSQL
credentials, and pull leases/materialization/credentials over HTTPS.

## Verification

- Backend: `just backend-test` (`go test ./...`, `go vet ./...`)
- Backend build (all 7 binaries, `internal/buildinfo` ldflags): `just backend-build`
- DB-backed tests: `just backend-dbtest` (`-race -tags=dbtest`, isolated
  `hexu_dbtest` database on the Compose Postgres; never the dev database)
- Frontend: `just web-test` (`pnpm typecheck`, `pnpm lint`, `pnpm build`)
- Full local verification: `just test`; deep gate: `./scripts/verify`
  (`--runtime` adds sandbox probes + live API/worker proofs)
- Start PostgreSQL: `just compose-up`; run API: `just api`; web: `just web`

Go commands use `GOTMPDIR=$PWD/.cache/go-tmp` and `GOCACHE=$HOME/.cache/go-build`
as encoded in `justfile` to keep temp build directories inside the workspace cache.

## Current constraints

- No fake scan results, fake repository connections, or dead action buttons.
- Parcelot must remain independently installable; KERN is a source of patterns,
  not a runtime dependency.
- Scanner/update/agent execution runs **only** in the isolated external
  workers above. The control-plane job runner executes trusted orchestration
  jobs only (sync, inventory, scheduling, notifications, intelligence sync).
- Every schema change is a new goose migration (`0001`..`0059` shipped);
  SAML 2.0 SP, SCIM 2.0 provisioning, and SIEM audit streaming shipped in
  migration `0051` (`docs/operations/enterprise.md`); never edit an applied
  migration.
- Docs-only lanes: edit markdown/JSON only - zero Go/TypeScript/CSS changes.
