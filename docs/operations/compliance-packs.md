# Compliance evidence packs, retention, IAM depth, and DR

Parcelot provides self-contained compliance evidence mappings, data retention
with legal holds, custom RBAC roles, CIDR/session/rate-limit access policies,
RFC 9116 vulnerability disclosure metadata, and reproducible DR/resilience
drill scripts (migration `0094`).

## Compliance evidence packs (`POST /api/v1/reports/evidence-pack`)

Supported profiles: `soc2`, `iso27001`, `nis2`, `cra`, `nist_ssdf`. Every pack
maps controls directly to live stored database counts (projects, scan runs,
SBOMs, findings, assessments, audit events, legal holds, and CBOM presence) and
carries the explicit notice:

> Evidence mapping only - not legal advice or formal certification.

## Retention and legal holds

- `PARCELOT_RETENTION_DAYS` (default `365`, `0` = unlimited).
- `POST /api/v1/retention/prune`: dry-run by default; refuses deletion whenever
  an active `org_legal_holds` row exists and records the skipped run in
  `retention_runs`.
- `GET/POST /api/v1/retention/legal-holds` and
  `POST /api/v1/retention/legal-holds/:id/release`.

## Enterprise IAM depth

- `GET/POST /api/v1/iam/roles` & `DELETE /api/v1/iam/roles/:id`: custom roles
  validated against the explicit allowlist (`projects:read`, `projects:write`,
  `scans:run`, `findings:triage`, `policies:manage`, `compliance:export`,
  `audit:read`, `cases:manage`).
- `GET/PUT /api/v1/iam/access-policy`: CIDR allowlist (`netip.ParsePrefix`),
  max session hours (`1..720`), API RPM quota (`0..100000`), and break-glass
  audit flag.

## Self-security and drills

- `GET /.well-known/security.txt` (RFC 9116, configured via
  `PARCELOT_SECURITY_CONTACT`).
- `scripts/verify-dr`: disposable dump/restore parity drill reporting measured
  RTO and default backup RPO.
- `scripts/verify-resilience`: unit and race DB checks for lease recovery,
  offline egress refusal, and air-gap bundle tamper rejection.
