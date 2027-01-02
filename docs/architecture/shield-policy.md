# Shield policy, overrides and scoped exceptions

Date: 2026-12-31. Status: implemented and tested (P22-06, migration
[`migrations/0075_shield_policy.sql`](../../migrations/0075_shield_policy.sql)).

P22-06 extends the `parcelot shield` install gate with organization-level
policy, environment profiles, signal-to-policy mapping, scoped expiring
dual-control exceptions, effective decision evaluation, and audit/SIEM
delivery.

## Organization policy

`GET /api/v1/shield/policy` returns the organization policy with revision;
`PUT /api/v1/shield/policy` (admin + write) validates and stores it:

```json
{
  "schema": "parcelot.shield.policy.v1",
  "allow": ["pkg:npm/approved@1.0.0"],
  "block": ["pkg:npm/blocked@1.0.0"],
  "warn": ["pkg:npm/review@1.0.0"],
  "signal_policy": {"pkg.malware.feed": "block", "pkg.advisory.match": "warn"},
  "profiles": {
    "dev": {"signal_policy": {"pkg.malware.feed": "allow"}},
    "ci": {"fail_open": true},
    "prod": {"block": ["pkg:npm/prod-only-blocked@1.0.0"]}
  },
  "fail_open": false
}
```

Validation rules:

- `schema` must be `parcelot.shield.policy.v1` when set; omitted defaults to it.
- Every `signal_policy` id must be a registered package risk signal from the
  P22-01 registry (`GET /api/v1/risk-signals/registry`); effects are
  `allow`/`warn`/`block`. Defaults map `pkg.malware.feed` and
  `pkg.dependency-confusion.indicator` to block and all other registry signals
  to warn.
- `profiles` keys are normalized to `dev`, `ci` or `prod` (aliases such as
  `development`/`production`/`test` are accepted); profiles override or append
  allow/block/warn lists, override signal policy per signal and may override
  `fail_open`.
- Lists allow at most 512 bounded single-line entries; the whole document is
  capped at 64 KiB.

## Effective evaluation

`POST /api/v1/shield/evaluate` (write scope) evaluates one package for an
environment (`dev` default, or `ci`/`prod`) and optionally a project:

1. Merge the selected environment profile over the base policy.
2. Explicit block list match -> `block`.
3. Explicit allow list match -> `allow`.
4. Active scoped exceptions matching environment, ecosystem, name, exact
   version (empty = any) and signal (empty = any) -> configured `allow`/`warn`
   effect, with `exception_id` returned.
5. Stored org package risk signals for the package PURL (P22-01
   `risk_signals`) mapped through `signal_policy`; missing mappings fall back
   to critical=block, high/medium=warn, low/info=allow.
6. Otherwise `allow`.

Each evaluation records a `shield.decision` audit event (unless `record=false`)
with decision, reason, signals, environment, exception id, policy revision,
source, fail-open state, package identity and optional project id. The
response includes `decision`, `policy_revision`, `purl` and `recorded`.

## Scoped dual-control exceptions

Exceptions live in `shield_exceptions` and are created pending by an admin:

- Scope fields: optional `project_id`, `ecosystem`, `package_name`, `version`,
  `environment` (`all`/`dev`/`ci`/`prod`), `signal_id`, `effect`
  (`allow`/`warn`), `reason`, and mandatory future `expires_at` within 365
  days.
- `POST /api/v1/shield/exceptions/{id}/approve` requires a **different** admin
  than the requester (`requested_by != approved_by`, also enforced by a DB
  check constraint); self-approval returns 409. Approval sets `active`,
  `approved_by`, `approved_at` and an optional decision note.
- `POST .../reject` rejects pending requests; `POST .../revoke` revokes pending
  or active exceptions. Expiry is evaluated at decision time and list/get
  responses compute `expired` after `expires_at`. Revoked, rejected, expired
  or same-user exceptions never apply.
- All create/approve/reject/revoke transitions are audited
  (`shield.exception.created|approved|rejected|revoked`).

## Audit export and SIEM

`shield.decision` and `shield.exception.*` rows are standard `audit_events`, so
`GET /api/v1/audit-events?format=csv` (formula-neutralized CSV) includes the
decision metadata and existing `siem_sinks` streaming delivers the same rows
through `AuditEventsAfterCursor` without a shield-specific SIEM path.

## CLI surface

Generated CLI commands from OpenAPI: `parcelot shield-policy get|set`,
`parcelot shield-policy evaluate`, `parcelot shield-exception
list|get|create|approve|reject|revoke`. MCP exposes `shield_policy` as a read
action; administrative policy/exception writes are CLI/API only
(`excluded:shield_policy_admin`).

## Tests

- `internal/shieldpolicy`: profiles, signal mapping, explicit lists, dual-control
  and expiry/scope exception semantics, validation.
- `internal/api` dbtest: API policy revision/validation, dev vs prod profile,
  self-approval 409, second-admin activation, evaluation with exception,
  expiry transition to block/expired, revoke, audit CSV export containing
  `shield.decision`, and SIEM cursor feed containing the decision event.
