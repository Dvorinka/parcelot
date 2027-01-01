# Native foundation audit (KERN-derived core)

Status: audited 2026-12-25 against `origin/main` at `c8f47e9`.

## Method

The historical reuse inventory (`docs/archive/kern-reuse-analysis.md` in commit
`55187cb`) listed the authentication, secrets, API conventions, project
connection model, audit log, health checks, logging/deployment, CLI foundation,
and dashboard shell rows. Each row was mapped to the current Parcelot sources
and reviewed for copied structure, wording, identifiers, queries, and tests
that still reflected the earlier KERN-derived foundation.

## Rewritten as Parcelot-owned foundations

| Area | Files | Outcome |
| --- | --- | --- |
| Password and token primitives | `internal/auth/auth.go` | Fresh Argon2id PHC encode/decode with strict field and parameter bounds, constant-time verification, timing-equal dummy verification, opaque token generation, and SHA-256 token hashing. OIDC/SAML helpers in `internal/auth` were added later as Parcelot SSO features and audited as original. |
| Secret sealing | `internal/secrets/secrets.go` | Fresh AES-256-GCM wrapper with 32-byte key validation, fresh nonce per seal, exact nonce-length check, minimum tag-length check, and nil-receiver fail-closed guards. |
| Runtime configuration | `internal/config/config.go` | Rewritten loader split into defaults, connection settings, storage overrides, observability checks, and fail-closed production validation. Environment names, defaults, and validation outcomes are preserved. |
| API foundations | `internal/api/api.go`, `internal/api/middleware.go`, `internal/api/limiter.go`, `internal/api/handlers_auth.go`, `internal/api/handlers_audit.go`, `internal/api/handlers_connections.go` | Router registration split by public, SCIM, webhook, worker, authenticated, and static groups; health/readiness/meta probes; auth, role, project-ACL, CSRF/origin, security-header, CORS, and gzip middleware; bounded sliding-window limiter; password login and token minting/revocation; audit JSON/CSV endpoint; connection sync and project synchronization helpers. |
| Store persistence | `internal/store/accounts.go`, `internal/store/audit.go`, `internal/store/store.go`, `internal/store/connections.go` | Rewritten bootstrap/account/session/API-token queries; audit insertion and parameterized filter query builder; connection/project upsert, instance identity, removal, counts, and lookup helpers. GitHub App and webhook store functions in [`internal/store/connections.go`](../../internal/store/connections.go) were left for the dedicated thread. |
| API process lifecycle | `cmd/parcelot-api/main.go` | Rewritten bootstrap and graceful shutdown orchestration with the same startup sequence, timeouts, worker/mirror drains, and tracer shutdown. |
| CLI foundation | `cmd/parcelot/main.go`, `cmd/parcelot/config.go`, `cmd/parcelot/connect.go` | Rewritten command dispatch, profile config load/save with `0600` permissions, client resolution, JSON API transport, password login, and browser device authorization flow. CI contract files (`cmd/parcelot/ci.go`, [`cmd/parcelot/metadata_test.go`](../../cmd/parcelot/metadata_test.go), `docs/integrations/ci-cd.md`) remain untouched. |

The rewrites preserve Argon2id PHC hashing, opaque token hashes, HttpOnly
session cookies, CSRF/origin enforcement, bounded login and device limiters,
AES-256-GCM nonce validation, fail-closed production config validation, org
isolation, audit writes, health/readiness, graceful shutdown, PostgreSQL queue
conventions, and worker credential separation.

## Audited and confirmed already original

- **Frontend shell:** `apps/web/src/components/layout.tsx`,
  `apps/web/src/components/ui.tsx`, `apps/web/src/index.css`, and
  `apps/web/src/main.tsx` now implement the Parcelot knight mark, coral action
  system, Parcelot navigation, command palette, drawers, skeleton states, and
  route tree. No KERN-derived layout, tokens, or route shell remains; left
  unchanged.
- **Deployments:** `deployments/` Dockerfiles, Compose files, systemd units,
  and Helm chart are already Parcelot-specific (non-root UIDs, read-only
  containers, capability drops, separate worker services). No KERN runtime
  configuration remains; left unchanged.
- **CLI feature commands:** `cmd/parcelot/github_app.go`,
  `cmd/parcelot/automation.go`, and `cmd/parcelot/airgap.go` are later Parcelot
  features rather than copied KERN foundation files. The GitHub App CLI is
  owned by the separate GitHub App/webhook thread.
- **Store device auth and registry connections:** `internal/store/device_auth.go`
  and the registry-connection section of `internal/store/connections.go` are
  Parcelot additions after the reuse inventory and contain no KERN foundation
  code.

## Residual derivative files and deliberate exclusions

- `internal/api/handlers_connections.go` GitHub App handlers and
  `internal/store/connections.go` GitHub App store functions are excluded for
  the separate GitHub App/webhook thread.
- `cmd/parcelot/ci.go`, `cmd/parcelot/metadata_test.go`,
  `cmd/parcelot/ci_coverage_test.go`, and `docs/integrations/ci-cd.md` are
  excluded for the separate CI-contract thread.
- Applied migrations under `migrations/` were not edited.
- No KERN identifiers, comments, runtime dependencies, or copied CI domain
  models remain in the rewritten files.

## Verification

- `go test ./internal/auth ./internal/secrets ./internal/config ./internal/api ./internal/store ./cmd/parcelot ./cmd/parcelot-api`
- `go vet ./...`
- `./scripts/verify`
- Database-backed tests and frontend gates run through `./scripts/verify` when
  PostgreSQL and the pnpm workspace are available.
