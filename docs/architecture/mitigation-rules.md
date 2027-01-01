# Virtual mitigation rules

Parcelot can generate a temporary, approval-gated virtual patch from advisory
version evidence (`installed_version` -> `fixed_version`) and an operator-supplied
request signature. The generator is pure and deterministic
(`internal/mitigation`, schema `parcelot.mitigation.v1`).

## Safety properties

- **Log-only by default.** A rule created without `mode` uses `mode=log_only`,
  emits `SecRuleEngine DetectionOnly` and `pass,log` actions, and matches
  requests without blocking them. `mode=block` is an explicit opt-in and emits
  `deny,status:403` with `SecRuleEngine On`.
- **Never auto-enables.** `POST /api/v1/projects/{id}/mitigation-rules` always
  stores a `draft` rule. Activation requires a separate admin approval by a
  different user (`approved_by <> requested_by`); expired drafts and
  self-approval fail closed with `409`.
- **Version-bounded lifetime.** Every rule records `version_evidence`
  (installed/fixed version, affected range, expiry basis) and an `expires_at`
  timestamp bounded to 1-720 hours (default 168). Rules past `expires_at`
  transition to `expired` and cannot be approved or treated as active.
- **Cannot auto-apply.** The API returns SecLang and ingress annotations; it
  never writes to a cluster, ingress controller or WAF.

## API

- `POST /api/v1/projects/{id}/mitigation-rules` — generate a draft rule.
  Request fields: `vulnerability_id`, `package_name`, optional `ecosystem`,
  `installed_version`, `fixed_version`, optional `affected_range`, `target`
  (`uri`, `query`, `headers`, `user_agent`, `body`, `method`), `pattern`
  (bounded regular expression), optional `engine` (`coraza`, `modsecurity`,
  `nginx-ingress`), optional `mode` (`log_only` default, `block`), optional
  `ttl_hours`.
- `GET /api/v1/mitigation-rules` — list rules, optionally filtered by
  `project_id` and `status` (`draft`, `active`, `expired`, `revoked`).
- `GET /api/v1/mitigation-rules/{id}` — one rule with SecLang, ingress
  annotations and version evidence.
- `POST /api/v1/mitigation-rules/{id}/approve` — admin approval (dual-control).
- `POST /api/v1/mitigation-rules/{id}/revoke` — stop a draft or active rule.

CLI commands are generated from the OpenAPI catalog (`parcelot mitigation-rule
list|get|create`; approval is human-only and stays outside MCP). MCP exposes
read actions through `parcelot_search_remediation` and write actions through
`parcelot_remediation_actions` with preview/confirm.

## Generated output

Example SecLang for a log-only rule:

```text
# parcelot-cve-2026-9999-example-web-args (9051234)
# Temporary mitigation until example-web >= 1.2.4; expires 2027-01-08T12:00:00Z
SecRuleEngine DetectionOnly
SecRule ARGS "@rx (?i)\.\./\.\./etc/passwd" "id:9051234,phase:1,pass,log,msg:'Parcelot virtual patch CVE-2026-9999 for example-web 1.2.3 (fixed in 1.2.4) - log_only',tag:'parcelot-mitigation',tag:'CVE-2026-9999'"
```

Ingress annotations include the snippet under
`nginx.ingress.kubernetes.io/modsecurity-snippet` plus `parcelot.dev/mitigation-*`
metadata annotations (rule id, mode, engine, expires_at) and, for the
`nginx-ingress` engine, `nginx.ingress.kubernetes.io/enable-modsecurity=true`.

## Test harness

`internal/mitigation.RunSuite` evaluates generated rules against fixture
requests (method, URI, query, headers, body). The unit test suite proves a
block-mode rule matches and blocks a vulnerable fixture request while a benign
request suite does not match, that log-only rules match without blocking, and
that invalid version evidence, patterns, targets, modes and TTLs are rejected.
