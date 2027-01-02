-- +goose Up
-- Phase 25 remainder: AARTS v0.1 runtime safety policy, verdict ledger, and
-- agent-authored PR guardrail evaluations.
CREATE TABLE IF NOT EXISTS aarts_policies (
    org_id                  uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    profile                 text NOT NULL DEFAULT 'dev' CHECK (profile IN ('dev','ci','enterprise')),
    fail_mode               text NOT NULL DEFAULT 'fail_open' CHECK (fail_mode IN ('fail_open','fail_closed')),
    blocked_patterns        jsonb NOT NULL DEFAULT '[]'::jsonb,
    allowed_hosts           jsonb NOT NULL DEFAULT '[]'::jsonb,
    require_pr_verification boolean NOT NULL DEFAULT false,
    agent_author_patterns   text[] NOT NULL DEFAULT '{}'::text[],
    updated_by              uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at              timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS aarts_verdicts (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id       uuid REFERENCES projects(id) ON DELETE SET NULL,
    host             text NOT NULL DEFAULT '',
    hook_point       text NOT NULL,
    tool_category    text NOT NULL DEFAULT '',
    decision         text NOT NULL CHECK (decision IN ('allow','deny','ask')),
    severity         text NOT NULL DEFAULT 'info',
    confidence       text NOT NULL DEFAULT 'high',
    rule_ids         text[] NOT NULL DEFAULT '{}'::text[],
    explanation      text NOT NULL DEFAULT '',
    redacted_subject text NOT NULL DEFAULT '',
    evidence_json    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS aarts_verdicts_org_created_idx
    ON aarts_verdicts (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_pr_guard_evaluations (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id      uuid REFERENCES projects(id) ON DELETE SET NULL,
    repo_full_name  text NOT NULL DEFAULT '',
    pr_number       int NOT NULL DEFAULT 0,
    head_sha        text NOT NULL DEFAULT '',
    detected_agent  text NOT NULL DEFAULT '',
    passed          boolean NOT NULL DEFAULT true,
    reasons         jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_packet jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS agent_pr_guard_evaluations_org_created_idx
    ON agent_pr_guard_evaluations (org_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS agent_pr_guard_evaluations;
DROP TABLE IF EXISTS aarts_verdicts;
DROP TABLE IF EXISTS aarts_policies;
