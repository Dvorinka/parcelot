-- +goose Up
-- +goose StatementBegin
CREATE TABLE IF NOT EXISTS intelligence_delta_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    source_id uuid REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    source_key text NOT NULL,
    event_type text NOT NULL CHECK (event_type IN (
        'advisory.added','advisory.changed','advisory.removed',
        'kev.changed','epss.changed',
        'feed.synced','feed.unchanged','feed.failed',
        'match.added','match.removed','match.changed'
    )),
    subject_key text NOT NULL,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    external_id text,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intelligence_delta_events_org_time_idx
    ON intelligence_delta_events (org_id, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS intelligence_delta_events_org_type_idx
    ON intelligence_delta_events (org_id, event_type);
CREATE INDEX IF NOT EXISTS intelligence_delta_events_project_idx
    ON intelligence_delta_events (project_id, occurred_at DESC);
CREATE TABLE IF NOT EXISTS intelligence_delta_runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    source_id uuid REFERENCES intelligence_sources(id) ON DELETE SET NULL,
    source_key text NOT NULL,
    result text NOT NULL CHECK (result IN ('applied','debounced','failed')),
    changed_items integer NOT NULL DEFAULT 0,
    affected_projects integer NOT NULL DEFAULT 0,
    events_emitted integer NOT NULL DEFAULT 0,
    duration_ms integer NOT NULL DEFAULT 0,
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intelligence_delta_runs_org_time_idx
    ON intelligence_delta_runs (org_id, created_at DESC, id DESC);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS intelligence_delta_runs;
DROP TABLE IF EXISTS intelligence_delta_events;
-- +goose StatementEnd
