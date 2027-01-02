-- +goose Up
-- Phase 29: verified live asset inventory, observations/drift, strictly passive
-- parcelot-sensor registrations, and correlated "exposed now" alerts.
CREATE TABLE IF NOT EXISTS monitored_assets (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id          uuid REFERENCES projects(id) ON DELETE SET NULL,
    kind                text NOT NULL CHECK (kind IN ('domain','mail_domain','endpoint','ip','certificate','deployment','sensor')),
    value               text NOT NULL,
    verified            boolean NOT NULL DEFAULT false,
    verification_method text NOT NULL DEFAULT '',
    verification_token  text NOT NULL DEFAULT '',
    verified_by         uuid REFERENCES users(id) ON DELETE SET NULL,
    verified_at         timestamptz,
    expires_at          timestamptz,
    metadata            jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, kind, value)
);

CREATE TABLE IF NOT EXISTS asset_observations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    asset_id      uuid NOT NULL REFERENCES monitored_assets(id) ON DELETE CASCADE,
    check_kind    text NOT NULL CHECK (check_kind IN ('email','dns','live_app','dast','sensor','log')),
    status        text NOT NULL CHECK (status IN ('ok','drift','alert')),
    summary       text NOT NULL DEFAULT '',
    findings_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    snapshot_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    drift_diff    jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS asset_observations_asset_time_idx
    ON asset_observations (org_id, asset_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS sensor_registrations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name          text NOT NULL,
    token_sha256  text NOT NULL UNIQUE,
    status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    passive_only  boolean NOT NULL DEFAULT true,
    last_seen_at  timestamptz,
    host_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by    uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS live_alerts (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id               uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id           uuid REFERENCES projects(id) ON DELETE SET NULL,
    asset_id             uuid REFERENCES monitored_assets(id) ON DELETE SET NULL,
    severity             text NOT NULL,
    title                text NOT NULL,
    confidence           text NOT NULL DEFAULT 'high',
    correlation_chain    jsonb NOT NULL DEFAULT '{}'::jsonb,
    expected_change_note text NOT NULL DEFAULT '',
    status               text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS live_alerts_org_status_idx
    ON live_alerts (org_id, status, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS live_alerts;
DROP TABLE IF EXISTS sensor_registrations;
DROP TABLE IF EXISTS asset_observations;
DROP TABLE IF EXISTS monitored_assets;
