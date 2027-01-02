-- +goose Up
-- Phase 26: staged remediation campaigns, timeline events, mitigation-until-patch
-- linkage, and opt-in auto-merge policy flag.
ALTER TABLE portfolio_update_campaigns
    ADD COLUMN IF NOT EXISTS rollout_stage text NOT NULL DEFAULT 'planned'
        CHECK (rollout_stage IN ('planned','canary','verifying','rolling_out','completed','paused','rolled_back')),
    ADD COLUMN IF NOT EXISTS canary_project_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
    ADD COLUMN IF NOT EXISTS verification_status text NOT NULL DEFAULT 'pending',
    ADD COLUMN IF NOT EXISTS verification_evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS paused_reason text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS linked_mitigation_rule_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
    ADD COLUMN IF NOT EXISTS auto_merge_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS remediation_campaign_events (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    campaign_id uuid NOT NULL REFERENCES portfolio_update_campaigns(id) ON DELETE CASCADE,
    stage       text NOT NULL DEFAULT '',
    event_type  text NOT NULL,
    actor_id    uuid REFERENCES users(id) ON DELETE SET NULL,
    summary     text NOT NULL DEFAULT '',
    metadata    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS remediation_campaign_events_camp_created_idx
    ON remediation_campaign_events (org_id, campaign_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS remediation_campaign_events;
ALTER TABLE portfolio_update_campaigns
    DROP COLUMN IF EXISTS auto_merge_enabled,
    DROP COLUMN IF EXISTS linked_mitigation_rule_ids,
    DROP COLUMN IF EXISTS paused_reason,
    DROP COLUMN IF EXISTS verification_evidence,
    DROP COLUMN IF EXISTS verification_status,
    DROP COLUMN IF EXISTS canary_project_ids,
    DROP COLUMN IF EXISTS rollout_stage;
