# Offline attestation verification (`P24-04`)

Parcelot verifies Sigstore bundles, DSSE in-toto statements (SLSA provenance
`v0.2`/`v1`, CycloneDX/SPDX SBOM attestations), and Cosign simple signatures
with the Go standard library only (`internal/attestation`). No network access
is required, so verification works unchanged in air-gapped environments.

## Verification semantics

- **Status values**: `verified`, `unverified`, `invalid`, `unsigned`.
- **Fail closed**: tampered payloads, subject digest mismatches, expired or
  untrusted X.509 chains, and invalid keys produce `invalid`. Embedded
  certificates without a supplied `trusted_root_pem` produce `unverified`,
  never `verified`.
- **Supported keys**: ECDSA (ASN.1 DER over SHA-256), Ed25519, and RSA
  (PKCS#1 v1.5 / PSS over SHA-256).
- **Persistence**: migration `0082_attestation_verifications.sql` stores
  outcomes in `artifact_attestations` and adds
  `require_verified_provenance` and `require_sbom_attestation` to
  `org_policies`.

## Policy gate integration

When `require_verified_provenance` is enabled on the organization policy,
every container image digest linked to a project (from `registry_image_digests`,
`scan_packages` `pkg:oci/`/`pkg:docker/`, or recorded attestations) must carry
a `verified` `cosign_signature` or `slsa_provenance` record, or policy
evaluation emits `provenance_unverified` (`verdict: "fail"`). When
`require_sbom_attestation` is enabled, missing verified SBOM attestations emit
`sbom_attestation_missing` (`verdict: "fail"`).

## Surfaces

- `POST /api/v1/projects/{id}/attestations/verify` (`parcelot attestation verify`, MCP `parcelot_scan_actions:verify_attestation`)
- `GET /api/v1/projects/{id}/attestations` (`parcelot attestation project-list`, MCP `parcelot_get_project:attestations`)
- `GET /api/v1/attestations` (`parcelot attestation list`, MCP `parcelot_search_scans:attestations`)
- Settings -> Policy exposes toggles for `require_verified_provenance` and `require_sbom_attestation`.
