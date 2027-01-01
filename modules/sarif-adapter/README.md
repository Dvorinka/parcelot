# SARIF adapter module (`parcelot.module.v1`)

Reference stdlib-only scanner module that reads precomputed `*.sarif` and
`*.sarif.json` reports inside the isolated `parcelot-scan-worker` sandbox and
emits `parcelot.module.output.v1` JSON with per-engine provenance
(`engine_name`, `engine_version`, `rule_id`, `package_purl`,
`vulnerability_id`, `image_digest`).

## Security boundary

- Zero network access (`network_allowlist: []`).
- Read-only workspace (`write_scope: []`).
- Reads regular files up to 4 MiB each; skips `.git` and `node_modules`.
- Ships no third-party scanner executables, images, or non-OSI rule sets.

Operators package and sign their own build with Ed25519 according to
[`docs/architecture/modules.md`](../../docs/architecture/modules.md).
