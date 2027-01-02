# AARTS v0.1 runtime safety and `parcelot agent-guard`

Parcelot implements a deterministic, zero-egress AARTS v0.1-compatible runtime
safety engine (`internal/aarts`) covering all 19 lifecycle hook points,
canonical tool taxonomy (`shell`, `file_write`, `file_read`, `web_request`,
`package_install`, `mcp_tool`, `skill_load`, `code_exec`), secret redaction,
and explicit `fail_open` (`dev`) vs `fail_closed` (`ci`/`enterprise`) profiles.

## Local CLI guard

```sh
parcelot agent-guard install --host claude-code --dir ./.agent-hooks --profile enterprise
parcelot agent-guard verify --dir ./.agent-hooks
parcelot agent-guard evaluate --profile enterprise --event-file event.json
parcelot agent-guard uninstall --dir ./.agent-hooks
```

`install` writes a hook shim plus `.parcelot-guard-manifest.json` containing
SHA-256 digests so `verify` detects modified or stripped hooks.

## API and audit ledger

- `GET/PUT /api/v1/aarts/policy` (admin write): org profile, fail mode,
  blocked patterns, allowed hosts, and agent PR verification gate.
- `POST /api/v1/aarts/evaluate`: evaluates an event and persists a secret-
  redacted verdict row in `aarts_verdicts` (migration `0092`).
- `GET /api/v1/aarts/verdicts`: recent verdict ledger.
- `POST /api/v1/aarts/pr-guard/evaluate` & `GET /api/v1/aarts/pr-guard/evaluations`:
  detects agent-authored PRs/commits (`Co-Authored-By`, branch prefixes) and
  checks verification scan, sensitive path approval, and secret-free gates.
- `POST /api/v1/ai/query`: deterministic read-only grounded query over
  allowlisted store projections (`findings`, `projects`, `security_graph`,
  `cbom`) with citations and zero external calls or dynamic SQL.

Repository, advisory, and prompt metadata is always treated as untrusted data,
never instructions. Local evaluation runs entirely offline.
