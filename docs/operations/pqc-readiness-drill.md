# Post-Quantum Readiness Drill

Operational runbook for validating Parcelot's cryptographic posture, hybrid TLS transport, CBOM exports, compliance mappings, and key custody health.

## Scope

- Transport policy: `PARCELOT_CRYPTO_POLICY` (`classical`, `hybrid_preferred`, or `hybrid_required`). Default `hybrid_preferred` advertises `X25519MLKEM768` first.
- Sealed envelopes: `parcelot.pqc.envelope.v1` uses Go stdlib `crypto/mlkem` (FIPS 203 ML-KEM-768) + AES-256-GCM + Ed25519.
- Hybrid signatures: `parcelot.hybridsig.v1` pairs Ed25519 with a pluggable `pqc.PQCSigner` (for external FIPS 204 ML-DSA providers/HSMs) and rejects downgrade attempts when hybrid verification is required.
- Key custody: `LocalSealedCustody` wraps `secrets.Cipher` (AES-256-GCM). External hardware-bound custody implements `pqc.KeyCustodyProvider`.

## Drill steps

1. Check transport policy and custody health:
   - `GET /api/v1/pqc/status`
   - `GET /api/v1/pqc/custody`
2. Run a live TLS probe against an owned endpoint (honors `PARCELOT_OFFLINE_MODE` and egress host checks):
   - `POST /api/v1/pqc/probes/tls` with `{"host": "app.example.internal", "port": 443}`
   - Confirm `hybrid_pqc: true` and `curve_name: "X25519MLKEM768"` when the terminator supports hybrid TLS.
3. Scan repository crypto assets and export CycloneDX 1.6 CBOM:
   - `POST /api/v1/pqc/cbom/scan` (covers PEM certificates/public keys, SSH public keys, JWT headers, TLS/mTLS directives, Sigstore/GPG references, and source primitives)
   - `GET /api/v1/pqc/cbom/latest?format=cyclonedx`
4. Review engineering readiness scorecards (informational only; not legal advice):
   - `GET /api/v1/pqc/compliance-profiles` (`nist-ir-8547`, `cnsa-2.0`, `bsi-tr-02102`, `eu-nis2-enisa`, `eu-cra-crypto`)
   - `GET /api/v1/pqc/watch`
5. Record rollback notes if tightening `PARCELOT_CRYPTO_POLICY=hybrid_required` breaks legacy upstreams; switch back to `hybrid_preferred` via Settings -> Runtime.
