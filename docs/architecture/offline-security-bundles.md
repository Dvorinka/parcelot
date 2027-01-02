# Offline security bundles (`P24-13`)

`internal/airgap/security_bundle.go` packages YARA rule sets, ClamAV metadata,
tenant-local threat indicator feeds/entries, and already-signed
`parcelot.module.v1` archives inside an Ed25519-signed `parcelot.airgap.v1`
tar.gz bundle with inner `files/security-manifest.json`
(`parcelot.security.bundle.v1`).

Import fails closed before any database write if the outer signature, any
payload SHA-256, license metadata, or inner module Ed25519 signature fails
verification.

## Endpoints

- `POST /api/v1/airgap/security-bundles/export` (`parcelot airgap security-export`, MCP `parcelot_config_actions:export_security_bundle`)
- `POST /api/v1/airgap/security-bundles/import` (`parcelot airgap security-import`, MCP `parcelot_config_actions:import_security_bundle`)
- `GET /api/v1/airgap/security-bundles/freshness` (`parcelot airgap security-freshness`, MCP `parcelot_overview:security_bundle_freshness`)
