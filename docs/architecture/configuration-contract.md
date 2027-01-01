# Configuration and settings contract

Status: implemented (2026-01-01). Migration [`migrations/0081_instance_settings.sql`](../../migrations/0081_instance_settings.sql),
`internal/settings`, API routes under `/api/v1/settings/runtime`, generated CLI
`parcelot settings list|get|set|unset|sync|diff|schema`, MCP actions on the
`parcelot_overview`/`parcelot_config_actions` task tools, and Settings ->
Runtime in the web console implement this contract. Bootstrap values remain
ENV-only. The implementation notes at the bottom describe the shipped
surface.

## Goal

Operators must be able to configure and operate Parcelot from the web Settings
page, the CLI, or MCP without editing ENV files or deployment manifests. ENV
remains supported as bootstrap and fallback input, but a setting saved from the
app, CLI, or MCP is authoritative: it wins over ENV and updates the matching
entry in the managed ENV file.

## Precedence and source of truth

Effective value order, highest first:

1. Persisted explicit override written through the app, CLI, or MCP.
2. Process ENV or the managed ENV file value, when no explicit override exists.
3. Typed schema default.

Rules:

- A `set` stores an explicit override, validates it, audits it, applies it
  immediately when hot-reloadable (otherwise marks `restart_required`), and
  writes the same value to the managed ENV file entry.
- An `unset` removes the explicit override and removes the managed ENV entry so
  ENV or the schema default can supply the value again.
- `sync` reconciles the managed ENV file from persisted overrides
  idempotently. Startup also applies persisted overrides after reading ENV and
  repairs managed ENV entries from stored settings.
- If someone edits a managed ENV entry that has an explicit override, the
  persisted override still wins. The UI, CLI, and API surface the drift and
  `sync` repairs it.
- Values marked `bootstrap_only` in the registry stay ENV-only because they are
  needed before the database or key store exists. They are shown read-only in
  settings surfaces and never written by the settings sync.
- Secret settings are sealed at rest in the database or secret store, never
  returned by read APIs, logs, CLI output, or MCP. The managed ENV file is mode
  `0600`; secret writes accept values from stdin/prompt, never positional CLI
  arguments.

## Managed ENV file

- Path: ``PARCELOT_ENV_FILE`` (default: ``/etc/parcelot/api.env` (systemd unit path); worker files via `PARCELOT_WORKERS_ENV_FILE``), configurable for
  Compose, systemd, Helm, and development layouts.
- Writeback is atomic: hold a per-file lock, write a temporary file mode `0600`,
  fsync, rename over the target, and keep a bounded timestamped backup. Refuse
  symlinks and preserve comments, ordering, and unmanaged keys.
- The managed file contains only keys owned by the settings registry plus
  untouched lines. Writeback failure is reported as `env_sync: pending` or
  `error` with the path and reason; a failed write must not be reported as
  success. The stored override remains effective while sync is retried or the
  path is fixed.
- Bootstrap-only and release-lifecycle values are never rewritten by settings.

## One schema, all surfaces

One typed registry is the only list of settings. Each entry declares key, type,
scope, default, ENV variable, secret flag, validation, whether it is
hot-reloadable or restart-required, and whether it is bootstrap-only. The
registry feeds the UI form, API validation, generated CLI/MCP help, docs, and
tests. Adding a setting must be a one-place change plus tests.

### Web Settings

The Settings page renders registry groups and fields from the schema. Each field
shows the effective value, source badge (`App override`, `Environment`,
`Default`), ENV variable name, restart state, and validation errors. Secret
fields are write-only and show only `set` or `not set`. Actions: save, reset to
ENV/default, preview changes, and sync managed ENV file. The page reports
`env_sync` state and never requires a manual ENV file edit for normal setup.

### API

- `GET .../settings/schema`: registry metadata without secret values.
- `GET .../settings/runtime` (or app equivalent): effective values, source,
  scope, restart and `env_sync` state; secrets redacted.
- `PATCH` or `PUT .../settings/runtime`: validated batch or single-key update;
  optional dry-run preview; audit each key.
- `DELETE .../settings/runtime/:key`: unset explicit override and managed ENV
  entry.
- `POST .../settings/runtime/sync`: idempotent ENV writeback reconciliation.
- Authorization uses the app's owner/admin RBAC and write scope; mutations keep
  CSRF/origin checks and audit records. Every UI action calls these routes.

### CLI

``parcelot` settings list|get|set|unset|sync|diff|schema` (names may add existing
noun aliases) with `--json`, `--dry-run`, `--yes` where applicable. Secrets use
stdin or an interactive prompt. Output distinguishes effective source, restart
state, and ENV sync status. Exit codes match the app's API/CLI conventions.

### MCP

Read and write tools use the same schema, scopes, RBAC, redaction, and audit as
the API. Reads return effective values and sources without secrets. Writes
support preview first with explicit confirmation, and destructive reset/sync
follow the same confirmation rules as CLI. A read-only token cannot write. A
`schema` resource exposes the registry for agents; no human-approval-only
action is added to MCP.

## Acceptance gates

1. Precedence matrix: ENV only, default only, explicit override, ENV edit under
   override, reset, reset with invalid ENV, secret values, restart-required vs
   hot-reloadable.
2. Every setup flow that previously required a hand-edited ENV file works from
   UI, CLI, and MCP on a fresh database, with managed ENV updated.
3. Round-trip: change via UI, CLI, and MCP; restart the process; value remains
   effective and ENV matches; unset falls back; sync repairs drift.
4. Atomic writeback tests for comments, unknown keys, mode `0600`, symlink
   refusal, concurrent writers, read-only path, failed write reporting and
   backup retention.
5. Secret redaction in API, CLI, MCP, logs, audit, HTML, and error paths.
6. Audit, RBAC, CSRF, scope, and MCP confirmation parity; docs generated and
   route parity checks green.

## Bootstrap boundary for Parcelot

The following remain bootstrap-only in this workstream: `PARCELOT_DATABASE_URL`, `PARCELOT_SECRET_KEY`, `PARCELOT_HTTP_ADDR`, `PARCELOT_WEB_DIR`, and the first-boot `PARCELOT_BOOTSTRAP_*` seed. `PARCELOT_ENV` stays deployment profile.

Everything else that currently comes from ENV is registered as a runtime
setting and can be managed from Settings, CLI, and MCP.

## Current gap and target surfaces

Implementation shipped on 2026-01-01:

- `internal/settings` declares one typed registry (`Entries()`) covering every
  non-bootstrap `PARCELOT_*`, `OTEL_*` and `SENTRY_DSN` env key referenced by
  `internal/config/config.go`; `internal/settings` tests fail if any config env
  key is unmapped, duplicated, or mapped outside the bootstrap set. The registry
  drives `GET /api/v1/settings/runtime/schema`, validation, effective
  resolution, managed ENV sync, CLI/MCP catalog bindings and the Settings UI.
- Persisted overrides live in `instance_settings` (migration `0081`) with
  `value`, sealed `encrypted_value`/`nonce`, `is_secret`, `revision`,
  `updated_by`, `updated_at`. Secrets use `PARCELOT_SECRET_KEY` AES-GCM and
  never appear in API, CLI, MCP, audit or logs.
- `config.LoadWithOverrides(envOverrides)` resolves effective values with
  precedence persisted override > ENV > default; `cmd/parcelot-api` loads
  persisted overrides after opening the database and before constructing the
  server, artifacts, tracer and workers, and repairs the managed ENV file on
  startup. Hot-reloadable keys (`offline.mode`, `auto.sync.intelligence`) apply
  immediately; all other non-bootstrap keys return `restart_required`.
- Runtime routes: `GET /settings/runtime/schema`, `GET /settings/runtime`,
  `GET /settings/runtime/value?key=`, `GET /settings/runtime/env-diff`,
  `PUT /settings/runtime` (batch, `dry_run`, admin+write scope, per-key audit),
  `DELETE /settings/runtime/reset/{key}`, `POST /settings/runtime/sync` (admin
  role required; mutations require write scope).
- Managed ENV writeback (`internal/settings/envfile.go`) supports
  `PARCELOT_ENV_FILE` (default `/etc/parcelot/api.env`) and optional
  `PARCELOT_WORKERS_ENV_FILE`: per-file flock, symlink refusal, comment/order/
  unmanaged-key preservation, temp+fsync+rename atomic write mode `0600`,
  bounded timestamped backups, drift detection (`missing`/`mismatch`/`extra`)
  and honest `env_sync` `synced`/`pending`/`error` status.
- UI: Settings -> Runtime (admin-only) renders the schema-driven form with
  source badges, write-only secret fields, reset, save, managed ENV sync and
  drift status. CLI commands are generated from OpenAPI; MCP read/write actions
  use the existing task tools with preview/confirm and read-only token safety.
- Existing bootstrap, policy, S3, provider, notification and OSV bootstrap
  flows continue to validate through `config.Load` / `config.LoadWithOverrides`.

### Verify settings across clients

With Compose PostgreSQL running, build the binaries and console with
`just backend-build` and `just web-test`. Install the Playwright Chromium
browser or set `PLAYWRIGHT_CHROME`, then run `just settings-e2e`. The test
creates its own database in the local Compose container, starts a loopback API
with temporary managed files, and removes the database and files on exit.

It saves a generated secret in the browser, validates and changes the session
lifetime through the CLI and previews and applies a connection limit through
stdio MCP. After a process restart it checks the new cookie lifetime, checks
settings output and API logs for disclosure, introduces ENV drift, repairs it
and resets all three overrides. It needs no provider credentials.
