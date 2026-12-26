# Parcelot MCP server (`parcelot-mcp`)

`parcelot-mcp` is Parcelot's official Model Context Protocol server. It speaks MCP
protocol revision `2025-11-25` over standard input/output using
newline-delimited JSON-RPC 2.0 messages. Standard output is reserved for MCP
protocol messages; configuration failures go to standard error.

The server is only an authenticated client of the Parcelot HTTP API. It does not
connect to PostgreSQL, execute scanners or remediation agents, or read
artifact bytes.

**54 tools: 47 read-only by default, plus 7 opt-in write tools** exposed
only when `PARCELOT_MCP_ENABLE_WRITE=true` and the API token carries the
required server-side scope. Human approval (`/approve`) is never exposed
via MCP. Tool definitions live in `internal/mcp/tools.go`
(`func tools()`, `toolListForMode` filters `write: true` definitions unless
write mode is enabled); protocol behavior is covered by
`internal/mcp/server_test.go`.

## Build

```sh
just backend-build
```

The executable is written to `bin/parcelot-mcp` (`cmd/parcelot-mcp`). It has no
command-line flags.

## Credentials and configuration

The server requires a Parcelot API token. Parcelot enforces token scopes
server-side: read-only tokens cannot mint tokens, administer workers, or
mutate scan/intelligence state. Every token use updates the token's
server-side `last_used_at` audit metadata. The server requires:

- `PARCELOT_SERVER`: absolute `http` or `https` base URL, without credentials,
  query parameters, or a fragment. Example: `https://parcelot.example.com`.
- `PARCELOT_API_TOKEN`: a Parcelot bearer API token. Use a `read`-scoped token for
  default MCP use; add `agent:write` only when enabling opt-in
  propose/cancel agent actions.
- `PARCELOT_MCP_ENABLE_WRITE`: optional boolean (`false` default). Set `true`
  only to expose the 7 write tools below (which still require their
  server-side scopes).

Environment variables take precedence. If either value is absent, `parcelot-mcp`
reads `{"server":"...","token":"..."}` from `PARCELOT_MCP_CONFIG`, or from
`~/.config/parcelot/config.json` when unset. The file must not be readable by
group or others (mode `0600`); insecure permissions, malformed JSON, and
unknown fields are fatal startup errors. `parcelot-mcp` never writes the token
to stdout/stderr and redacts exact token occurrences in upstream responses.

```sh
install -m 700 -d ~/.config/parcelot-mcp
umask 077
cat > ~/.config/parcelot-mcp/config.json <<'JSON'
{
  "server": "https://parcelot.example.com",
  "token": "replace-with-a-read-scoped-token"
}
JSON
chmod 600 ~/.config/parcelot-mcp/config.json
export PARCELOT_MCP_CONFIG=~/.config/parcelot-mcp/config.json
```

Do not commit the config file or token.

## MCP client configuration

```json
{
  "mcpServers": {
    "parcelot": {
      "command": "/absolute/path/to/bin/parcelot-mcp",
      "env": {
        "PARCELOT_SERVER": "https://parcelot.example.com",
        "PARCELOT_API_TOKEN": "replace-with-a-read-scoped-token"
      }
    }
  }
}
```

## Argument conventions

UUID arguments are validated client-side before any upstream call. Common
optional paging arguments: `limit` (bounded, max 200 unless noted) and
`offset`. `project_id` filters are optional on portfolio-wide tools.
Required arguments are marked *(required)*.

## Read-only tools (47)

| Tool | Title | Parameters | Upstream |
| --- | --- | --- | --- |
| `parcelot_overview` | Parcelot overview | none | `GET /api/v1/overview` |
| `parcelot_get_autonomy_status` | Get platform autonomy status | none | `GET /api/v1/system/autonomy` |
| `parcelot_get_fix_this_week` | Get Fix this week | `limit` | `GET /api/v1/board/fix-this-week` |
| `parcelot_list_projects` | List Parcelot projects | none | `GET /api/v1/projects` |
| `parcelot_get_project_inventory` | Get project inventory | `project_id` *(required)*, `limit`, `offset` | `GET /api/v1/projects/{id}/inventory` |
| `parcelot_list_jobs` | List Parcelot jobs | `limit` | `GET /api/v1/jobs` |
| `parcelot_get_job` | Get Parcelot job | `job_id` *(required)* | `GET /api/v1/jobs/{id}` |
| `parcelot_list_scan_requests` | List scan requests | `limit` | `GET /api/v1/scan-requests` |
| `parcelot_get_scan_request` | Get scan request | `scan_request_id` *(required)* | `GET /api/v1/scan-requests/{id}` |
| `parcelot_list_scan_findings` | List scan findings | `scan_request_id` *(required)*, `limit`, `offset` | `GET /api/v1/scan-requests/{id}/findings` |
| `parcelot_list_scan_packages` | List scan packages | `scan_request_id` *(required)*, `limit`, `offset` | `GET /api/v1/scan-requests/{id}/packages` |
| `parcelot_list_project_findings` | List project findings | `project_id` *(required)*, `limit`, `offset` | `GET /api/v1/projects/{id}/findings` |
| `parcelot_list_portfolio_findings` | List portfolio findings | `project_id`, `severity`, `ecosystem`, `source`, `exposure` (`runtime`/`development`/`unknown`), `reachability` (`reachable`/`imported`/`unreachable`/`unknown`), `q`, `limit`, `offset` | `GET /api/v1/findings` |
| `parcelot_list_portfolio_advisories` | List portfolio advisories | `project_id`, `severity`, `ecosystem`, `source`, `exposure`, `reachability` (`reachable`/`imported`/`unreachable`/`unknown`), `sort` (`risk`/`repos`/`packages`/`epss`/`advisory`), `q`, `limit`, `offset` | `GET /api/v1/findings/advisories` |
| `parcelot_list_automation_items` | List GitHub automation PRs and issues | `project_id`, `kind` (`pull_request`/`issue`), `status` (`open`/`merged`/`closed`/`failed`), `limit` | `GET /api/v1/automation/items` |
| `parcelot_get_scan_diff` | Get scan diff | `scan_request_id` *(required)* | `GET /api/v1/scan-requests/{id}/diff` |
| `parcelot_list_scan_artifacts` | List scan artifacts | `scan_request_id` *(required)* | artifact metadata only (bytes never exposed) |
| `parcelot_list_intelligence_sources` | List intelligence sources | none | `GET /api/v1/intelligence/sources` |
| `parcelot_list_intelligence_items` | List intelligence feed items | `source`, `kind` (`advisories`/`all`/`kev`/`malware`/`scores`), `matched_only`, `sort` (`recent`/`impact`/`due_date`/`epss`/`id`), `q`, `limit`, `offset` | `GET /api/v1/intelligence/items` |
| `parcelot_list_intelligence_matches` | List intelligence matches | `project_id`, `signal` (`all`/`kev`/`high_epss`/`crit_high`), `source`, `ecosystem`, `sort` (`priority`/`epss`/`severity`/`recent`), `q`, `limit`, `offset` | `GET /api/v1/intelligence/matches` |
| `parcelot_list_finding_assessments` | List finding assessments | `project_id` *(required)* | `GET /api/v1/projects/{id}/finding-assessments` |
| `parcelot_list_sboms` | List SBOM exports | `project_id`, `limit`, `offset` | `GET /api/v1/sboms` |
| `parcelot_get_portfolio_report` | Get portfolio compliance report | none | `GET /api/v1/reports/portfolio` |
| `parcelot_get_project_report` | Get project compliance report | `project_id` *(required)* | `GET /api/v1/projects/{id}/report` |
| `parcelot_list_project_workspaces` | List project monorepo workspaces | `project_id` *(required)* | `GET /api/v1/projects/{id}/workspaces` |
| `parcelot_list_portfolio_campaigns` | List portfolio update campaigns | `limit` (max 100, default 25) | `GET /api/v1/updates/portfolio/campaigns` |
| `parcelot_list_update_requests` | List update requests | `project_id`, `limit` | `GET /api/v1/update-requests` |
| `parcelot_get_update_schedule` | Get update schedule | `project_id` *(required)* | `GET /api/v1/projects/{id}/update-schedule` |
| `parcelot_list_credential_grants` | List brokered credential grants | `project_id`, `limit` | `GET /api/v1/credential-grants` |
| `parcelot_get_dependency_graph` | Get project dependency graph | `project_id` *(required)*, `snapshot_id` | `GET /api/v1/projects/{id}/dependency-graph` |
| `parcelot_list_remediation_plans` | List remediation plans | `project_id`, `status` (`draft`/`in_progress`/`verifying`/`verified`/`failed`/`cancelled`), `limit` | `GET /api/v1/remediation-plans` |
| `parcelot_get_remediation_plan` | Get remediation plan | `remediation_plan_id` *(required)* | `GET /api/v1/remediation-plans/{id}` |
| `parcelot_get_severity_policy` | Get severity scoring policy | none | `GET /api/v1/intelligence/policy` |
| `parcelot_list_risk_acceptances` | List risk acceptances | `project_id`, `status` (`pending`/`approved`/`rejected`/`cancelled`/`revoked`), `limit` | `GET /api/v1/risk-acceptances` |
| `parcelot_get_risk_acceptance` | Get risk acceptance request | `risk_acceptance_id` *(required)* | `GET /api/v1/risk-acceptances/{id}` |
| `parcelot_list_org_members` | List organization members | none | `GET /api/v1/org/members` |
| `parcelot_list_teams` | List teams | none | `GET /api/v1/teams` |
| `parcelot_get_team` | Get team | `team_id` *(required)* | `GET /api/v1/teams/{id}` |
| `parcelot_get_observability_status` | Get observability status | none | `GET /api/v1/observability/status` |
| `parcelot_get_fleet_status` | Get HA fleet status | none | `GET /api/v1/fleet/status` |
| `parcelot_list_agent_workers` | List remediation agent workers | none | `GET /api/v1/agent-workers` |
| `parcelot_list_agent_tasks` | List remediation agent tasks | `project_id`, `status` (`queued`/`running`/`proposed`/`approved`/`rejected`/`pr_opened`/`failed`/`cancelled`), `limit` | `GET /api/v1/agent-tasks` |
| `parcelot_get_agent_task` | Get remediation agent task | `agent_task_id` *(required)* | `GET /api/v1/agent-tasks/{id}` |
| `parcelot_get_github_app_status` | Get GitHub App status | none | `GET /api/v1/github-app/status` |
| `parcelot_list_connections` | List provider connections | none | `GET /api/v1/connections` |
| `parcelot_list_audit_events` | List audit events | `action`, `q`, `limit`, `offset` - requires admin/owner API token | `GET /api/v1/audit-events` |
| `parcelot_list_webhook_deliveries` | List webhook deliveries | `limit` | `GET /api/v1/webhook-deliveries` |

## Opt-in write tools (7)

All require `PARCELOT_MCP_ENABLE_WRITE=true`; server-side scopes still apply.

| Tool | Title | Parameters | Upstream | Required scope |
| --- | --- | --- | --- | --- |
| `parcelot_reconcile_github_app` | Reconcile GitHub App installations | `app_id` | `POST /api/v1/github-app/reconcile` | admin `write` |
| `parcelot_sync_connection` | Sync provider connection | `connection_id` *(required)* | `POST /api/v1/connections/{id}/sync` | `write` |
| `parcelot_queue_agent_task` | Queue propose-only remediation agent task | `project_id` *(required)*, `title` *(required, 3-140 chars)*, `objective` *(required, 10-4000 chars)*, `provider` (`command`/`claude-code`/`codex`), `remediation_plan_id`, `target_paths` (comma-separated) | `POST /api/v1/projects/{id}/agent-tasks` | `agent:write` |
| `parcelot_cancel_agent_task` | Cancel remediation agent task | `agent_task_id` *(required)*, `reason` | `POST /api/v1/agent-tasks/{id}/cancel` | `agent:write` |
| `parcelot_quick_scan_project` | Quick OSV scan project | `project_id` *(required)* | `POST /api/v1/projects/{id}/scans/quick` | `write` (maintain) |
| `parcelot_open_security_pr` | Open GitHub security fix PR | `project_id` *(required)*; either `group_ecosystem` (`npm`/`golang`/`cargo`/`pypi`/`maven`/`gem`/`composer`/`all`) or `package_name` + `source_path`; optional `ecosystem`, `target_version` | `POST /api/v1/projects/{id}/automation/open-pr` | `write` |
| `parcelot_open_security_issue` | Open GitHub security tracking issue | `project_id` *(required)*, `mode` (`package`/`digest`), `package_name`, `ecosystem`, `source_path`, `min_severity` (`critical`/`high`/`medium`/`low`/`all`) | `POST /api/v1/projects/{id}/automation/open-issue` | `write` |

Notes:

- `reachability` filters findings by call-graph/import evidence
  (`reachable`, `imported`, `unreachable`, `unknown`; migration `0049`) on
  `parcelot_list_portfolio_findings` and `parcelot_list_portfolio_advisories`
  (upstream `?reachability=`). It composes with `exposure` and never
  fabricates evidence: unknown stays unknown.
- `parcelot_open_security_pr` validates client-side: provide `group_ecosystem`
  or both `package_name` and `source_path`.
- `parcelot_open_security_issue` is refused with `disclosure_confidential`
  when the project keeps vulnerability detail out of GitHub (the default
  for public repositories).
- Agent-task write tools are propose/cancel only; approval stays in the
  authenticated UI/API admin flow.

## Verification

`internal/mcp/server_test.go` covers tool listing by mode, argument
validation, and upstream error handling. Live runtime proof:
`scripts/verify_agents.py` (with `PARCELOT_VERIFY_MCP`), part of
`./scripts/verify --runtime`.
