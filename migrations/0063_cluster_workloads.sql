-- +goose Up
-- Live cluster workload inventory synced by runtime agents and correlated with
-- registry image digests, container scan findings, and KEV intelligence.
CREATE TABLE cluster_workloads (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    cluster text NOT NULL CHECK (cluster <> ''),
    namespace text NOT NULL DEFAULT '',
    workload text NOT NULL CHECK (workload <> ''),
    kind text NOT NULL DEFAULT '',
    image_reference text NOT NULL,
    repository text NOT NULL DEFAULT '',
    tag text NOT NULL DEFAULT '',
    digest text NOT NULL DEFAULT '',
    environment text NOT NULL DEFAULT 'unknown' CHECK (environment IN ('production','staging','development','unknown')),
    node text NOT NULL DEFAULT '',
    source text NOT NULL DEFAULT 'kubernetes',
    observed_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, cluster, workload, kind, image_reference)
);
CREATE INDEX cluster_workloads_org_digest_idx ON cluster_workloads(org_id, digest);
CREATE INDEX cluster_workloads_org_cluster_env_idx ON cluster_workloads(org_id, cluster, environment);
CREATE INDEX cluster_workloads_org_cluster_source_idx ON cluster_workloads(org_id, cluster, source);

-- +goose Down
DROP TABLE IF EXISTS cluster_workloads;
