# Reference Parcelot module (`modules/example`)

This is the reference `parcelot.module.v1` scanner module. It is a deterministic
fixture scanner: it walks the read-only input repository and emits one MEDIUM
`package_risk` finding (`MOD-EXAMPLE-001`) for every file containing the literal
fixture marker `PARCELOT_EXAMPLE_FIXTURE_FINDING`. The marker is a test fixture,
not a real vulnerability claim.

The module prints `parcelot.module.output.v1` JSON to stdout and needs no
network, no workspace write scope, and no host filesystem access.

## Build and manifest

```sh
CGO_ENABLED=0 go build -o example ./modules/example
```

Example manifest (sign it with an Ed25519 key whose public key is listed in
`PARCELOT_MODULE_TRUSTED_KEYS`; the signature is over the canonical manifest
JSON with `signature` omitted):

```json
{
  "schema": "parcelot.module.v1",
  "id": "example-fixture-scanner",
  "version": "1.0.0",
  "type": "scanner",
  "entrypoint": "bin/example",
  "inputs": ["filesystem"],
  "capabilities": {"network_allowlist": [], "read_scope": ["input"], "write_scope": []},
  "resource_limits": {"max_memory_mib": 256, "max_pids": 64, "max_cpu_millicores": 1000, "max_disk_mib": 64, "timeout_seconds": 300},
  "outputs": {"schema": "parcelot.module.output.v1", "kind": "findings"},
  "license": "MIT",
  "provenance": {"publisher": "Parcelot", "source_url": "https://github.com/Dvorinka/parcelot"}
}
```

Package `manifest.json` and `bin/example` into a `.tar.gz` archive and upload it
with `POST /api/v1/modules` (multipart field `archive`, admin + write scope) or
`parcelot module install --archive module.tar.gz` on a configured control plane.
The archive digest and manifest digest are pinned; activation requires a trusted
key in `PARCELOT_MODULE_TRUSTED_KEYS`. The module runs only in
`parcelot-scan-worker` under `parcelot-sandbox`; no module code executes in
`parcelot-api`.

When `write_scope` is empty the sandbox workspace is mounted read-only. When
`network_allowlist` is empty the sandbox has network policy `none`.
