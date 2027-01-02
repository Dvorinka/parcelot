-- +goose Up
-- Signed intelligence snapshots exported to or imported from air-gap bundles.
-- The signed manifest records per-source digests, timestamps and licenses;
-- snapshot ids are attached to reports and findings responses.
CREATE TABLE intelligence_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    snapshot_id text NOT NULL CHECK (char_length(snapshot_id) BETWEEN 8 AND 128),
    schema text NOT NULL,
    bundle_type text NOT NULL CHECK (bundle_type IN ('full','delta')),
    base_snapshot_id text NOT NULL DEFAULT '' CHECK (char_length(base_snapshot_id) <= 128),
    key_id text NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 128),
    manifest_sha256 text NOT NULL CHECK (char_length(manifest_sha256) = 64),
    signature text NOT NULL,
    source_count integer NOT NULL DEFAULT 0 CHECK (source_count >= 0),
    manifest jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('exported','applied')),
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    applied_at timestamptz,
    UNIQUE (org_id, snapshot_id)
);
CREATE INDEX intelligence_snapshots_org_applied_idx
    ON intelligence_snapshots (org_id, status, applied_at DESC NULLS LAST, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS intelligence_snapshots_org_applied_idx;
DROP TABLE IF EXISTS intelligence_snapshots;
