-- +goose Up
-- Bring-your-own-key threat-intel connector configurations and tenant-local
-- items. API keys are sealed at rest; deleting a connector cascades and
-- immediately removes all tenant-local items.
CREATE TABLE byo_connectors (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    provider text NOT NULL CHECK (provider IN ('patchstack','snyk','socket','gen')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    base_url text NOT NULL CHECK (char_length(base_url) BETWEEN 1 AND 300),
    api_key_ciphertext bytea NOT NULL,
    api_key_nonce bytea NOT NULL,
    status text NOT NULL DEFAULT 'connected' CHECK (status IN ('connected','error','disabled')),
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 1000),
    last_sync_at timestamptz,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, provider)
);
CREATE INDEX byo_connectors_org_idx ON byo_connectors (org_id, provider);

CREATE TABLE byo_connector_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connector_id uuid NOT NULL REFERENCES byo_connectors(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    external_id text NOT NULL CHECK (char_length(external_id) BETWEEN 1 AND 256),
    title text NOT NULL DEFAULT '',
    summary text NOT NULL DEFAULT '',
    severity text NOT NULL DEFAULT 'unknown' CHECK (severity IN ('critical','high','medium','low','unknown')),
    package_name text NOT NULL DEFAULT '' CHECK (char_length(package_name) <= 256),
    ecosystem text NOT NULL DEFAULT '' CHECK (char_length(ecosystem) <= 32),
    aliases jsonb NOT NULL DEFAULT '[]'::jsonb,
    fixed_versions jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_url text NOT NULL DEFAULT '' CHECK (char_length(evidence_url) <= 1024),
    license text NOT NULL,
    redistribution_class text NOT NULL CHECK (redistribution_class IN ('tenant_local_no_redistribution')),
    provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
    raw jsonb NOT NULL,
    raw_sha256 text NOT NULL CHECK (char_length(raw_sha256) = 64),
    fetched_at timestamptz NOT NULL,
    UNIQUE (connector_id, external_id)
);
CREATE INDEX byo_connector_items_connector_idx ON byo_connector_items (connector_id, severity, external_id);
CREATE INDEX byo_connector_items_org_idx ON byo_connector_items (org_id, connector_id);

-- +goose Down
DROP INDEX IF EXISTS byo_connector_items_org_idx;
DROP INDEX IF EXISTS byo_connector_items_connector_idx;
DROP TABLE IF EXISTS byo_connector_items;
DROP INDEX IF EXISTS byo_connectors_org_idx;
DROP TABLE IF EXISTS byo_connectors;
