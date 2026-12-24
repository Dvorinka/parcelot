-- +goose Up
-- Deployments extracted from repository compose and Kubernetes configuration
-- files, with the environment they target and the image they run. Registry
-- image digests link to these rows by digest or repository:tag.
CREATE TABLE deployments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    source_path text NOT NULL DEFAULT '',
    workload text NOT NULL DEFAULT '',
    environment text NOT NULL DEFAULT 'unknown' CHECK (environment IN ('production','staging','development','unknown')),
    image_reference text NOT NULL,
    image_repository text NOT NULL DEFAULT '',
    image_tag text NOT NULL DEFAULT '',
    image_digest text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, source_path, workload, environment, image_reference)
);
CREATE INDEX deployments_org_env_idx ON deployments(org_id, environment);
CREATE INDEX deployments_digest_idx ON deployments(org_id, image_digest);
CREATE INDEX deployments_project_idx ON deployments(project_id);

-- +goose Down
DROP TABLE IF EXISTS deployments;
