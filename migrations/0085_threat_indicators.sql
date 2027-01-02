-- +goose Up
-- Tenant-local threat indicator feeds, exact indicator entries, and scan matches.
CREATE TABLE threat_indicator_feeds (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL,
    source_url text NOT NULL DEFAULT '',
    license text NOT NULL,
    attribution text NOT NULL DEFAULT '',
    freshness_slo_hours integer NOT NULL DEFAULT 24 CHECK (freshness_slo_hours >= 1),
    last_synced_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE threat_indicators (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    feed_id uuid NOT NULL REFERENCES threat_indicator_feeds(id) ON DELETE CASCADE,
    indicator_type text NOT NULL CHECK (indicator_type IN ('domain','url','ip','sha256')),
    value text NOT NULL,
    confidence text NOT NULL DEFAULT 'medium' CHECK (confidence IN ('high','medium','low')),
    severity text NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
    description text NOT NULL DEFAULT '',
    expires_at timestamptz,
    provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, feed_id, indicator_type, value)
);
CREATE INDEX threat_indicators_lookup_idx ON threat_indicators (org_id, indicator_type, value);

CREATE TABLE threat_indicator_matches (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    indicator_id uuid NOT NULL REFERENCES threat_indicators(id) ON DELETE CASCADE,
    indicator_type text NOT NULL,
    indicator_value text NOT NULL,
    file_path text NOT NULL,
    line_number integer NOT NULL DEFAULT 0,
    severity text NOT NULL,
    confidence text NOT NULL,
    stale boolean NOT NULL DEFAULT false,
    feed_name text NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    matched_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX threat_indicator_matches_org_project_idx ON threat_indicator_matches (org_id, project_id, matched_at DESC);

-- +goose Down
DROP INDEX IF EXISTS threat_indicator_matches_org_project_idx;
DROP TABLE IF EXISTS threat_indicator_matches;
DROP INDEX IF EXISTS threat_indicators_lookup_idx;
DROP TABLE IF EXISTS threat_indicators;
DROP TABLE IF EXISTS threat_indicator_feeds;
