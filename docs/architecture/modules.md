# Signed modules (`parcelot.module.v1`)

Date: 2026-12-31. Status: implemented and tested (migration [`migrations/0071_modules.sql`](../../migrations/0071_modules.sql),
scan type constraint [`migrations/0072_module_scan_type.sql`](../../migrations/0072_module_scan_type.sql)).

Parcelot modules are signed, digest-pinned process-boundary extensions. The
control plane verifies and stores manifests only; module binaries execute
exclusively in `parcelot-scan-worker` through `parcelot-sandbox`. No module
code path exists in `parcelot-api`.

## Manifest and archive

A module is a bounded `.tar.gz` archive (<= 16 MiB, <= 64 regular files) with:

- `manifest.json` — strict `parcelot.module.v1` manifest:
  - `schema`, `id`, `version`, `type` (`scanner`/`signaler`/`mitigation`),
    `entrypoint` (safe relative, executable), `inputs` (`filesystem`),
    `capabilities` (`network_allowlist`, `read_scope`, `write_scope`),
    `resource_limits` (`max_memory_mib`, `max_pids`, `max_cpu_millicores`,
    `max_disk_mib`, `timeout_seconds`), `outputs` (`schema`
    `parcelot.module.output.v1`, `kind` `findings`), `license`, `provenance`,
    and `signature`.
  - `signature` is a base64 Ed25519 signature over the canonical manifest JSON
    with `signature` omitted. Public keys are configured in
    `PARCELOT_MODULE_TRUSTED_KEYS` (comma-separated base64 Ed25519 keys). With
    no trusted keys configured, installs fail closed.
- The executable entrypoint (and optional helper files) under safe relative
  paths. Symlinks, traversal, duplicates, oversized entries and non-executable
  entrypoints are rejected.

Installation computes both `manifest_sha256` (canonical Fast/stable manifest
digest, used as the worker `engine.config_sha256` pin) and `archive_sha256`
(pinned artifact digest). The archive bytes are stored in the configured
artifact store (control-plane or object-store) at
`orgs/<org>/modules/<id>/<version>/<sha256>.tar.gz`.

## Capabilities and worker execution

The worker downloads the pinned module archive, verifies archive/manifest
digests against the work envelope, unpacks it into the disposable run workspace
and executes the entrypoint as the sandbox engine binary with the read-only
input path as its only argument. It prints `parcelot.module.output.v1` JSON to
stdout; the worker validates it and ingests it as normal
`parcelot.scan.normalized.v1` evidence with `scan_type=module`, stamping
`module_id`, `module_version` and `module_manifest_sha256` on every finding's
`source_provenance`.

The worker derives the effective isolation policy from the manifest itself even
if the work envelope differs:

- empty `network_allowlist` -> `network_policy=none` (no network namespace
  uplink/proxy);
- non-empty `network_allowlist` -> `controlled-egress` limited to those hosts;
- empty `write_scope` -> `ReadOnlyWorkspace=true` (sandbox `/work` is mounted
  read-only); non-empty `write_scope` allows disposable tmpfs workspace writes
  only, never host writes;
- memory/PID/CPU/disk/timeout limits come from `resource_limits`.

A module attempting undeclared network or filesystem writes fails closed in
the sandbox (`TestSandboxModuleCapabilitiesFailClosed`, run by
`./scripts/verify --runtime`).

## API, CLI and MCP

- `GET /api/v1/modules` lists org-scoped installed modules (read).
- `POST /api/v1/modules` multipart `archive` installs a signed module (admin +
  write scope; audit `module.installed`).
- `DELETE /api/v1/modules/{id}` removes a registration (admin + write; audit
  `module.removed`). Archive bytes stay immutable for retention; no new scan
  can pin a removed module.
- `POST /api/v1/projects/{id}/module-scans` queues one scanner module against
  the project's latest complete snapshot (admin + write; work artifact kind
  `module`). The scan worker pool must declare `module` in its
  `capabilities.scan_types`.
- CLI: `parcelot module list|install|remove`, `parcelot project module-scan`.
- MCP: `parcelot_search_scans:modules` (read) plus opt-in preview/confirm
  actions `parcelot_config_actions:install_module|remove_module` and
  `parcelot_scan_actions:module_scan`.

Reference module source lives in `modules/example` (built and run by tests).
