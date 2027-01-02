# Staged remediation campaigns and developer velocity

Phase 26 extends portfolio update campaigns (migration `0093`) with explicit
rollout stages, verification gates, mitigation-until-patch retirement, bounded
release-note risk analysis, policy-gated auto-merge preview, and event-backed
effectiveness metrics.

## Staged rollout lifecycle

Campaigns progress `planned -> canary -> verifying -> rolling_out -> completed`:

- `GET /api/v1/updates/portfolio/campaigns/:id`: campaign detail, linked
  mitigation rules, and ordered `remediation_campaign_events`.
- `POST /api/v1/updates/portfolio/campaigns/:id/advance`: refuses to advance
  from `verifying` to `rolling_out` until verification has passed.
- `POST /api/v1/updates/portfolio/campaigns/:id/verify`: on `passed=false`,
  automatically sets `rollout_stage=paused` and records the failure reason; on
  `passed=true`, automatically retires linked P23-05 mitigation rules.
- `POST /api/v1/updates/portfolio/campaigns/:id/rollback`: moves the campaign
  to `rolled_back` with an audited timeline entry.
- `POST /api/v1/updates/portfolio/campaigns/:id/link-mitigation`: attaches a
  draft or active P23-05 mitigation rule until verification passes.

## Supporting surfaces

- `POST /api/v1/upgrade-confidence/release-notes`: untrusted-data breaking
  change marker scanner with cited lines and explicit `unknown` confidence.
- `POST /api/v1/updates/auto-merge/evaluate`: dry-run evaluator (`enabled=false`
  kill switch default) enforcing CI green, confidence minimum, breaking risk,
  owner approval, and branch protection.
- `GET /api/v1/reports/remediation-effectiveness`: real DB-backed counts, fix
  acceptance rate, mean time to patch (hours), feedback counts, and retired
  mitigation rules.
- `parcelot fix --ecosystem <eco> --package <name> --source-path <path> --target-version <ver>`:
  deterministic dry-run preview reusing `internal/remediation.SuggestFix`.
