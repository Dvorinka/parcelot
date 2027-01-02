# Post-Quantum & Cryptographic Readiness

Parcelot implements crypto-agility, hybrid post-quantum transport, hybrid sealed envelopes, CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) scanning, Mosca Harvest-Now-Decrypt-Later (HNDL) scenario planning, and prioritized migration roadmaps using Go 1.27 standard library primitives (`crypto/mlkem` and `crypto/tls`).

## Transport Policy (`PARCELOT_CRYPTO_POLICY`)

Controlled via environment variable or Settings -> Runtime (`crypto.policy`):

- `hybrid_preferred` (default): advertises `X25519MLKEM768` first with `X25519` and `P-256` fallback on outbound TLS clients wrapped by `internal/egress`.
- `hybrid_required`: enforces TLS 1.3 minimum and `X25519MLKEM768` exclusively.
- `classical`: restricts outbound curve preferences to `X25519`, `P-256`, `P-384`.

## Hybrid Envelope (`parcelot.pqc.envelope.v1`)

`internal/pqc.Seal` and `Open` implement a hybrid envelope combining:
1. NIST FIPS 203 **ML-KEM-768** key encapsulation (`crypto/mlkem`).
2. **AES-256-GCM** authenticated encryption using the derived 32-byte shared key.
3. **Ed25519** signature over the canonical envelope header, ciphertext, nonce, and encapsulated key so tampering or wrong keys fail closed.

## CBOM Scanning & CycloneDX 1.6

`POST /api/v1/pqc/cbom/scan` inspects PEM certificates/public keys and source/configuration text without storing private keys, classifying assets into:
- `quantum_safe` (e.g., ML-KEM, ML-DSA, SLH-DSA, AES-256-GCM)
- `grover_reduced` (e.g., AES-128)
- `quantum_vulnerable_shor` (e.g., RSA >= 2048, ECDSA, Ed25519, X25519, TLS 1.3 without hybrid KEM)
- `weak_classical` (e.g., MD5, SHA-1, DES/RC4, RSA < 2048, TLS 1.0/1.1)

Results are persisted in `crypto_readiness_snapshots` and `crypto_assets` (migration `0087`) and exportable as CycloneDX 1.6 JSON (`GET /api/v1/pqc/cbom/latest?format=cyclonedx`).

## Mosca HNDL Calculator & Migration Planner

- `POST /api/v1/pqc/hndl` evaluates `X + Y > Z` across the selected horizon and 5/10/15-year scenarios. **CRQC arrival date unknown - scenario-based planning.**
- `GET /api/v1/pqc/migration-plan` maps discovered CBOM assets to prioritized remediation steps aligned with NIST IR 8547, CNSA 2.0, BSI TR-02102, and EU CRA milestones. **Regulatory mappings are planning guidance only - not legal advice.**

## Console Surface

Navigate to `/crypto` to inspect the active transport policy, CBOM asset inventory, download CycloneDX 1.6 JSON, run Mosca HNDL scenario planning, and view the prioritized migration roadmap.
