-- +goose Up
-- +goose StatementBegin
DO $$
DECLARE
    con_name text;
BEGIN
    FOR con_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'projects'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE projects DROP CONSTRAINT %I', con_name);
    END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE projects
    ADD CONSTRAINT projects_status_check CHECK (status IN ('active', 'disabled', 'removed'));

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS hidden boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS hidden_at timestamptz,
    ADD COLUMN IF NOT EXISTS hidden_by uuid REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS disabled_at timestamptz,
    ADD COLUMN IF NOT EXISTS disabled_by uuid REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS projects_org_status_hidden_idx
    ON projects (org_id, status, hidden);

ALTER TABLE connections
    ADD COLUMN IF NOT EXISTS skip_archived_repos boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS project_sync_exclusions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    connection_id uuid REFERENCES connections(id) ON DELETE SET NULL,
    provider text NOT NULL,
    instance_key text NOT NULL DEFAULT '',
    external_repo_id text NOT NULL DEFAULT '',
    repo_full_name text NOT NULL,
    reason text NOT NULL DEFAULT '',
    excluded_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS project_sync_exclusions_org_name_idx
    ON project_sync_exclusions (org_id, provider, instance_key, lower(repo_full_name));

CREATE UNIQUE INDEX IF NOT EXISTS project_sync_exclusions_org_ext_idx
    ON project_sync_exclusions (org_id, provider, instance_key, external_repo_id)
    WHERE external_repo_id <> '';

CREATE INDEX IF NOT EXISTS project_sync_exclusions_org_conn_idx
    ON project_sync_exclusions (org_id, connection_id);

-- +goose Down
DROP TABLE IF EXISTS project_sync_exclusions;

ALTER TABLE connections
    DROP COLUMN IF EXISTS skip_archived_repos;

DROP INDEX IF EXISTS projects_org_status_hidden_idx;

ALTER TABLE projects
    DROP COLUMN IF EXISTS disabled_by,
    DROP COLUMN IF EXISTS disabled_at,
    DROP COLUMN IF EXISTS hidden_by,
    DROP COLUMN IF EXISTS hidden_at,
    DROP COLUMN IF EXISTS hidden;

UPDATE projects SET status = 'active' WHERE status = 'disabled';

-- +goose StatementBegin
DO $$
DECLARE
    con_name text;
BEGIN
    FOR con_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'projects'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE projects DROP CONSTRAINT %I', con_name);
    END LOOP;
END $$;
-- +goose StatementEnd

ALTER TABLE projects
    ADD CONSTRAINT projects_status_check CHECK (status IN ('active', 'removed'));
