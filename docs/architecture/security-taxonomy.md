# Unified security finding taxonomy and policy actions (`P24-11`)

`internal/secfinding` normalizes findings across every Parcelot scan class into
12 canonical categories: `dependency_vuln`, `sast`, `secret`, `iac`,
`container`, `dast`, `license`, `malware`, `threat_indicator`,
`attack_surface`, `supply_chain`, and `provenance`.

All scanner-supplied titles, messages, paths, and evidence maps carry an
explicit untrusted-data notice and pass through `secfinding.RedactSecrets` /
`secfinding.RedactMap` (GitHub tokens, AWS keys, Slack tokens, npm/PyPI tokens,
Bearer/Basic headers, PEM private keys, URL userinfo credentials).

## Policy actions and reversible quarantine

Migration `0083_security_taxonomy_and_policy_actions.sql` adds:

- `security_policy_rules`: per-org/environment rules mapping `(category, environment, min_severity)` to `notify`, `warn`, `block_install`, `fail_gate`, or `quarantine_flag`.
- `finding_quarantines`: reversible quarantine flags (`active` -> `released` with `release_reason`). Quarantine never deletes raw artifacts or findings; every change is audited.

## Endpoints

- `GET /api/v1/security/taxonomy`
- `GET/POST /api/v1/security/policy-rules`, `DELETE /api/v1/security/policy-rules/{id}`
- `POST /api/v1/security/policy-rules/evaluate`
- `GET/POST /api/v1/security/quarantines`, `POST /api/v1/security/quarantines/{id}/release`
