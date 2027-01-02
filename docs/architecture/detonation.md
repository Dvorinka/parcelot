# Sandboxed package detonation (`parcelot.detonation.v1`)

Date: 2026-12-31. Status: implemented and tested (P22-03, migration
[`migrations/0074_detonation.sql`](../../migrations/0074_detonation.sql)).

Sandboxed detonation is an **opt-in** scan-worker capability that executes
package-declared install hooks in a disposable bubblewrap sandbox and captures
structural behavioral evidence. No package archive is extracted or executed by
`parcelot-api`; the control plane validates archive bytes statically, stores
them as immutable artifacts, queues a `package-detonation` scan request, and
verifies the worker-signed report before persisting findings.

Behavioral reports are always labelled `behavioral_evidence=true` and
`block_authority=false`. They are never a sole cause for blocking a package;
pair them with static archive analysis (`PARCELOT-ARCHIVE-*`), advisory feeds,
malicious-package feeds or org policy.

## Opt-in worker configuration

The feature is disabled by default and fails closed when a worker receives
detonation work without being enabled.

| Environment variable | Purpose |
| --- | --- |
| `PARCELOT_SCAN_WORKER_DETONATION_ENABLED=true` | Enable the detonation adapter and probe on this worker |
| `PARCELOT_SCAN_WORKER_DETONATION_SIGNING_KEY` | Base64 Ed25519 private key (32-byte seed or 64-byte key) used to sign each report |
| `PARCELOT_SCAN_WORKER_DETONATION_PROBE` | Optional probe executable path (defaults to the scan-worker binary itself) |

Workers register through the normal API with `capabilities.scan_types`
including `package-detonation` and **must** include
`capabilities.detonation_public_key` (base64 Ed25519 public key matching the
worker signing key). Registration fails with 400 when the capability is
declared without a valid public key. Claims remain capability-gated by the
existing `scan_requests.scan_type` predicate.

## Request flow

1. `POST /api/v1/projects/{id}/detonations` (multipart, admin role + write
   scope + project maintain permission) accepts `archive` (zip or tar.gz, up
   to 64 MiB), `ecosystem` (`npm`, `pypi`, `cargo`, `golang`, `gem`,
   `composer`, `nuget`, `pub`), `package_name`, `package_version`, optional
   `network_policy` (`none`, the default, or `controlled-egress` with
   `allowed_egress` comma-separated bare hostnames), `idempotency_key`,
   `priority` and `max_attempts`.
2. `internal/archiveinspect` validates the archive statically; invalid
   archives and invalid policy values fail with explicit 400 responses. The
   bytes are stored under `orgs/<org>/detonations/packages/<sha256>.<ext>` as
   artifact kind `package-archive`.
3. The API creates a `scan_requests` row (`scan_type=package-detonation`,
   target kind `package-archive` with pinned archive SHA-256 and package
   identity, engine `detonation-probe` version `1`) and a `detonations` row
   with `status=queued`, `behavioral_evidence=true`, `block_authority=false`.
4. `parcelot-scan-worker` claims the work, downloads the digest-verified
   archive into the run input directory, and runs
   `parcelot-scan-worker detonation-probe ...` as the sandbox engine.

## Sandbox execution and telemetry

The worker derives and enforces the effective policy regardless of envelope
differences: credentials are always `none`, root filesystem is read-only,
`NoNewPrivileges` is set, `/work` is a writable disposable tmpfs limited by
`MaxDiskMiB`, and the systemd user scope enforces `MemoryMax`, `TasksMax`,
`CPUQuota`, and timeout cancellation. `network_policy=none` runs with no
network namespace uplink or proxy; `controlled-egress` allows only the
declared host allowlist through the existing CONNECT proxy and nftables rules.

For detonation runs, `parcelot-sandbox --detonation-runtime` exposes public
read-only host runtime paths (`/bin`, `/sbin`, `/lib`, `/lib64`, `/usr`,
`/usr/local`, `/etc/ld.so.cache`) so a POSIX shell and coreutils are available
to install hooks. `/etc` (except CA certificates and the loader cache),
`/home`, `/root`, `/var` and `/tmp` are never bound. Existing seccomp,
zero-capability, read-only-root and tmpfs boundaries remain active.

The probe writes `parcelot.detonation.v1` JSON to stdout (so a package that
fills the disk quota cannot prevent report delivery) with:

- `hooks`: each executed package hook name, script SHA-256, exit code,
  timeout flag, duration and bounded stdout/stderr byte counts. Raw script
  text, stdout and stderr are never persisted or returned.
- `process_events`: executable basenames observed in the bounded shell trace
  (`sh -x`), aggregated per hook.
- `file_events`: created/modified/deleted files in the package root with size
  and SHA-256, plus observed attempts to address paths outside the
  disposable workspace.
- `network_events`: network tool invocations observed in the shell trace with
  sanitized target host and the policy verdict (`blocked_by_network_namespace`,
  `allowlist_allowed`, `allowlist_denied`).
- `syscall_telemetry`: seccomp mode/filter count, `no_new_privs`, and
  ptrace/mount/chroot enforcement probes attempted only when a seccomp filter
  is active.
- `limits`, `network_policy`, `allowed_egress`, `behavioral_evidence=true`,
  `block_authority=false` and the human-readable non-block-authority note.

Wave 1 executes npm `preinstall`/`install`/`postinstall` hooks and best-effort
PyPI `setup.py install` when `python3` is present in the sandbox runtime.
Other ecosystems record package metadata only and emit an explicit warning
rather than fabricating behavior. Syscall telemetry is the enforced sandbox
posture and blocked-syscall probes; it is not a full per-syscall ptrace trace
(ptrace is blocked by the sandbox seccomp policy).

## Signed output and evidence

The worker canonicalizes the report, computes `report_sha256`, and signs the
digest with its Ed25519 key (`signature`, `signing_key_sha256`). The normalized
output (`parcelot.detonation.output.v1`) embeds the canonical report,
signature metadata and deterministic package/finding rows. Every finding uses
`finding_kind=package_risk`, `reachability_tier=unknown`, and
`source_provenance.behavioral_evidence=true`,
`source_provenance.block_authority=false`.

On completion the control plane:

1. verifies the worker's registered `detonation_public_key` matches
   `signing_key_sha256`;
2. verifies `report_sha256`, canonical report bytes and the Ed25519 signature;
3. rebuilds package/finding rows from the signed report and rejects any
   normalized output whose rows differ (tampered findings are rejected with
   422 `invalid_normalized_output`);
4. persists scan evidence, the signed report JSON and signature metadata in
   the `detonations` row in the same transaction as the terminal scan result.

## API, CLI and MCP

- `POST /api/v1/projects/{id}/detonations` queues one detonation (multipart).
- `GET /api/v1/detonations?project_id=&status=&limit=&offset=` lists
  org-scoped detonation records.
- `GET /api/v1/detonations/{id}` returns one record including the signed report
  after completion.
- CLI: `parcelot detonation create|list|get` (generated from OpenAPI).
- MCP: `parcelot_search_scans:detonations` and
  `parcelot_search_scans:detonation` read actions. Multipart file upload is
  CLI/API only (`excluded:file_upload` in the MCP coverage decision).

## Verification

- Unit: `go test ./internal/detonation ./internal/scanworker` covers probe
  behavior capture, signature/tamper rejection, deterministic findings and
  opt-in enforcement.
- Sandbox: `PARCELOT_TEST_SANDBOX=1 go test -v ./internal/scanworker -run
  TestSandboxDetonation` runs the real probe inside bubblewrap and asserts
  file/process/network telemetry, blocked `blocked.invalid` curl egress, the
  64 MiB tmpfs quota stopping a 96 MiB write, seccomp/blocked-syscall posture
  and behavioral non-block labels. It runs as part of `./scripts/verify
  --runtime`.
- DB/API: `just backend-dbtest` covers queue, validation, worker key
  registration, signed result acceptance, tampered-result rejection and report
  persistence.
