-- +goose Up
ALTER TABLE ai_policies ADD COLUMN use_case_limits jsonb NOT NULL DEFAULT '{}';
ALTER TABLE ai_providers ADD COLUMN consecutive_failures integer NOT NULL DEFAULT 0;
ALTER TABLE ai_usage DROP CONSTRAINT ai_usage_status_check,
    ADD CONSTRAINT ai_usage_status_check CHECK (status IN ('reserved','ok','error','blocked')),
    ADD COLUMN estimated_tokens boolean NOT NULL DEFAULT false,
    ADD COLUMN pricing_source text NOT NULL DEFAULT '',
    ADD COLUMN pricing_date text NOT NULL DEFAULT '',
    ADD COLUMN budget_warning boolean NOT NULL DEFAULT false;

CREATE TABLE ai_artifacts (
    job_id uuid PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES ai_providers(id) ON DELETE CASCADE,
    cache_key text NOT NULL,
    body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 6000),
    citations text[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_artifacts_cache_idx ON ai_artifacts (org_id, project_id, provider_id, cache_key, created_at DESC);

-- +goose Down
DROP TABLE ai_artifacts;
UPDATE ai_usage SET status='error', error='Unsettled request at rollback' WHERE status='reserved';
ALTER TABLE ai_usage DROP CONSTRAINT ai_usage_status_check,
    ADD CONSTRAINT ai_usage_status_check CHECK (status IN ('ok','error','blocked')),
    DROP COLUMN estimated_tokens, DROP COLUMN pricing_source, DROP COLUMN pricing_date, DROP COLUMN budget_warning;
ALTER TABLE ai_providers DROP COLUMN consecutive_failures;
ALTER TABLE ai_policies DROP COLUMN use_case_limits;
