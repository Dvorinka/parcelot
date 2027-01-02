# Policy-as-Code, Admission Gate, Security Cases, MFA, and Audit Chain

Migration `0096_pac_admission_cases_mfa_audit.sql` closes the Phase 30 remainder across declarative policy bundles, Kubernetes-shaped admission evaluation, MCP gateway checks, model artifact safety scanning, security case management, MFA/step-up foundations, and tamper-evident audit logging.

## Policy-as-Code and Admission Gate

- Package: `internal/pac` (`ParseBundle`, `Evaluate`).
- Storage: `policy_bundles` (YAML or JSON spec, `fail_closed` default) and `admission_evaluations`.
- Endpoints:
  - `GET /api/v1/policy-as-code/bundles`
  - `POST /api/v1/policy-as-code/bundles` (admin, write scope)
  - `POST /api/v1/policy-as-code/simulate` (dry-run evaluation, no persistence)
  - `POST /api/v1/admission/evaluate` (returns an `admission.k8s.io/v1` `AdmissionReview` envelope with `decision`, honoring non-expired workload/namespace exemptions)

## Model Artifact Safety Scanning and MCP Gateway

- Package: `internal/aibom/model_scan.go` (`ScanModelArtifact`), `POST /api/v1/aibom/scan-model`. Flags unsafe pickle opcodes and unsigned model artifacts without executing untrusted payloads.
- Package: `internal/mcp/gateway.go` (`EvaluateGatewayCall`), storage `mcp_gateway_policies`.
  - `PUT /api/v1/mcp-gateway/policies` (admin, write scope)
  - `POST /api/v1/mcp-gateway/evaluate` (checks allow/deny lists, RPM ceiling, and optional org AARTS policy)

## Security Cases and Ticket Payloads

- Store: `internal/store/cases.go` (`security_cases`, `security_case_comments`).
- Endpoints: `GET/POST /api/v1/cases`, `GET/PATCH /api/v1/cases/:id`, `POST /api/v1/cases/:id/comments`, `POST /api/v1/cases/:id/ticket-payload` (formats deterministic Jira, Linear, GitHub, or ServiceNow payloads without external side effects).
- Console: `/security?tab=cases`.

## MFA, Passkey Challenges, Step-Up, and Key Rotation

- Packages: `internal/auth/totp.go`, `internal/auth/passkey.go`, `internal/secrets/rotate.go`.
- Endpoints: `GET /api/v1/auth/mfa/status`, `POST /api/v1/auth/mfa/totp/enroll`, `POST /api/v1/auth/mfa/totp/verify`, `POST /api/v1/auth/mfa/passkey/begin`, `POST /api/v1/auth/step-up`.
- TOTP secrets are sealed with the configured `secrets.Cipher`; step-up tokens are stored solely as SHA-256 hashes with a 10-minute expiry.

## Tamper-Evident Audit Hash Chain

- `internal/store/audit_chain.go` serializes chained inserts per organization using `pg_advisory_xact_lock`, computes `chain_seq`, `prev_hash`, and SHA-256 `entry_hash` over Postgres canonical `jsonb::text`.
- `GET /api/v1/audit-events/verify` (admin) walks `chain_seq` in order and reports `valid`, `checked`, and `broken_at_seq` on any tampered row or broken link.
- Console: Settings -> Audit includes a Chain verification control alongside MFA status.
