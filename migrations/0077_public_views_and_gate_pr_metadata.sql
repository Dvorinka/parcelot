-- +goose Up
ALTER TABLE policy_evaluations
    ADD COLUMN pr_number integer NOT NULL DEFAULT 0 CHECK (pr_number >= 0),
    ADD COLUMN pr_url text NOT NULL DEFAULT '',
    ADD COLUMN pr_title text NOT NULL DEFAULT '',
    ADD COLUMN pr_state text NOT NULL DEFAULT '',
    ADD COLUMN pr_author text NOT NULL DEFAULT '',
    ADD COLUMN pr_base_ref text NOT NULL DEFAULT '',
    ADD COLUMN pr_head_ref text NOT NULL DEFAULT '',
    ADD COLUMN pr_merged boolean NOT NULL DEFAULT false,
    ADD COLUMN pr_metadata_at timestamptz;

CREATE INDEX policy_evaluations_commit_idx
    ON policy_evaluations(org_id, project_id, lower(commit_sha), evaluated_at DESC);

CREATE TABLE public_views (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope IN ('project', 'repository', 'github_account')),
    scope_key text NOT NULL,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    repo_full_name text NOT NULL DEFAULT '',
    account_login text NOT NULL DEFAULT '',
    public_id text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT false,
    title text NOT NULL DEFAULT '',
    subtitle text NOT NULL DEFAULT '',
    sections jsonb NOT NULL DEFAULT '["verdict","pull_request","evidence","repository","history"]'::jsonb,
    expires_at timestamptz,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX public_views_org_scope_key_uidx
    ON public_views(org_id, scope, scope_key);
CREATE INDEX public_views_public_id_idx
    ON public_views(public_id) WHERE enabled;
CREATE INDEX public_views_org_idx
    ON public_views(org_id, updated_at DESC);

-- +goose Down
DROP TABLE IF EXISTS public_views;
DROP INDEX IF EXISTS policy_evaluations_commit_idx;
ALTER TABLE policy_evaluations
    DROP COLUMN IF EXISTS pr_metadata_at,
    DROP COLUMN IF EXISTS pr_merged,
    DROP COLUMN IF EXISTS pr_head_ref,
    DROP COLUMN IF EXISTS pr_base_ref,
    DROP COLUMN IF EXISTS pr_author,
    DROP COLUMN IF EXISTS pr_state,
    DROP COLUMN IF EXISTS pr_title,
    DROP COLUMN IF EXISTS pr_url,
    DROP COLUMN IF EXISTS pr_number;
