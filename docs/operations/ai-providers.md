# Optional AI drafts and spending limits

Parcelot works without an AI account. Scanning, prioritization, reports, policy
decisions and existing automation stay deterministic. A scan, feed refresh or
page view never schedules a model call. Only a provider test or an explicit
draft request can contact a model.

## Decide where analysis runs

- **Your coding agent.** On Connect, issue a read-only token for your CLI or
  MCP client. For example, ask Codex or Claude Code to review the output of
  `parcelot finding list --json`, retain the finding IDs and propose tests.
  With MCP, ask for `parcelot_search_risk` action `findings`. Your agent controls
  what leaves its environment. Its charges are outside Parcelot's ledger.
- **A connected model.** An organization admin adds a provider in Settings >
  AI providers. Verify the destination before entering a key. Test sends a
  short, project-free message and can incur costs even with drafts off. An
  endpoint or protocol change requires clearing or replacing the key.
  The API seals keys under `PARCELOT_SECRET_KEY`. To supply a provider configuration
  with a key from a secrets manager, pipe its JSON into
  `parcelot ai provider-create --body-file - --yes`. Keep keys out of command
  arguments, tickets and model conversations.

For local inference, use a loopback or private endpoint reachable **from the
API container**. Offline mode refuses public endpoints. Local inference does
not prevent the selected gateway itself from forwarding data. Check gateway
logging, retention and routing before enabling it. The adapter rejects
redirects and link-local destinations. Remote providers require HTTPS.

## Request a draft

1. Save an organization policy with AI enabled and at least one allowed use
   case. Leave **Allow all projects** off to require explicit project opt-in.
2. Select a project. An explicit disabled override always wins. An enabled
   override can restrict the organization list. An empty project list inherits
   the organization list. The project model overrides the organization model
   for that use case, then the provider default applies.
3. In **Project draft**, choose an enabled provider and draft type. Review the
   sharing notice, then choose **Generate draft**. Only admins with write
   access can request a draft. Project readers can retrieve a draft by job ID.
4. Check the cited findings. The text is a suggestion. The provider cannot
   publish a PR, file an issue, change severity, approve work or execute tools.

The seven templates cover triage, a PR description, an issue, matched threat
signals, dependency context, a remediation plan and proposed release notes.
They use up to five eligible active findings from the first 50 portfolio
results. The threat template requires matched signals. This is a summary of
existing evidence. It does not fetch articles, review source code or read
a complete PR diff.

The CLI and MCP use the same permission checks and accounting.

```sh
parcelot ai provider-list --json
parcelot ai explain "$PROJECT_ID" --provider_id "$PROVIDER_ID" --use_case triage_explanation --dry-run
parcelot ai explain "$PROJECT_ID" --provider_id "$PROVIDER_ID" --use_case triage_explanation --yes --json
parcelot ai analysis "$PROJECT_ID" "$JOB_ID" --json
parcelot ai usage-summary --project_id "$PROJECT_ID" --json
```

For MCP, preview `parcelot_config_actions` action `queue_ai_analysis` with
`id`, `provider_id` and `use_case`. Confirm only after reviewing scope and
cost. Retrieve via `parcelot_get_project` action `ai_analysis` with `id` and
`job_id`. Read-only MCP cannot queue a draft.

## Data flow and deletion

The request contains advisory identifiers, ecosystem, severity, reachability,
known exploitation and probability signals, and source identifiers. Package
names and installed/fixed versions require `include_packages`. Code, repository
paths, raw advisory prose and account identity are omitted. Even identifiers
can reveal sensitive dependencies. The endpoint receives the selected model
and its own authentication credential.

The job stores the requester's ID, provider ID, use case, sharing flag and
input digest. The response is separate from evidence. Unknown citation
references, stray CVE/GHSA IDs, invalid JSON and extra output fields cause a
refusal. Valid references do not establish factual accuracy. Review all text.

The cache matches the organization, project, provider configuration, model,
prompt version and evidence. A matching draft from the preceding 24 hours
can satisfy a new job without a call. Changed evidence or settings can make
an old result stale. Artifacts follow job retention. Deleting a provider
removes its sealed key and artifacts. Historical usage and audit metadata
remain. Revoke the upstream credential separately.

## Budgets and cost estimates

Organization budgets include connection tests and all projects. Project
budgets cover only that project. In **Model and limits by use case**, set
daily, monthly or single-request limits. Single-request caps always apply.
Zero adds no limit. Daily and monthly periods start at UTC midnight. The
dashboard shows lifetime totals and the ten most recent attempts.

PostgreSQL serializes reservations per organization before dispatch. The
reservation uses UTF-8 prompt bytes plus a framing allowance and up to 768
output tokens for drafts or 8 for tests. A hard limit refuses requests
that would exceed the available balance. Soft thresholds mark the request
with a warning. A blocked attempt has no charge. When valid usage arrives,
it replaces the reservation. Missing or invalid usage keeps the estimate.
An interrupted settlement retains a reservation for its accounting period.
Each retry must reserve capacity again. Three consecutive provider errors
disable the provider. Check the endpoint, then edit it to re-enable.

Set `PARCELOT_AI_PRICES` on each API replica to a JSON array, then restart.
Use the exact provider UUID and requested model or deployment. The following
illustrative rates are **test values**. Replace them with contracted USD per
million tokens and a non-sensitive source label.

```json
[{"provider":"d36bde95-0b07-4831-bf5d-5353236f2bbf","model":"example","version":"contract-1","source":"internal rate card","effective_date":"2026-12-01","input_usd_per_million":1,"output_usd_per_million":2,"cached_input_usd_per_million":0.5}]
```

An unpriced model shows unknown cost. A hard cost cap also refuses calls
when prior spend in the same scope and period has unknown cost. Configure
prices before testing a provider if you need hard cost limits immediately.
Updating a rate does not rewrite prior rows. Prices exclude taxes, fixed fees
and provider-specific billing tiers. A provider can report more tokens than
reserved. Set a vendor-side cap for a contractual spending ceiling.

To stop new requests, disable the provider. Already dispatched data cannot
be recalled. Disable the organization policy to stop project drafts while
retaining connection tests. To roll back, stop API replicas, back up
PostgreSQL and restore the previous build with its matching database backup.
The migration down step discards draft artifacts and per-use-case limits.
