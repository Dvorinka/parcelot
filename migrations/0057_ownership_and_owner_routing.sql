-- +goose Up
-- Project ownership from repository CODEOWNERS plus owner routing for
-- notification rules. Rules are stored as a parsed [{pattern, owners}] array
-- with the source path and commit they were read from.
CREATE TABLE project_codeowners (
    project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    source_path text NOT NULL DEFAULT '',
    commit_sha text NOT NULL DEFAULT '',
    rules jsonb NOT NULL DEFAULT '[]'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX project_codeowners_org_idx ON project_codeowners(org_id);

ALTER TABLE notification_rules ADD COLUMN owner text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE notification_rules DROP COLUMN IF EXISTS owner;
DROP TABLE IF EXISTS project_codeowners;
