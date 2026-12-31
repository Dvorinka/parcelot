-- +goose Up
-- Signed, digest-pinned process-boundary modules (`parcelot.module.v1`).
-- Module archives live in the artifact store; this table pins their digests,
-- manifest, signature, capabilities and limits for worker execution.
CREATE TABLE modules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    module_id text NOT NULL CHECK (module_id ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
    version text NOT NULL CHECK (char_length(version) BETWEEN 1 AND 32),
    module_type text NOT NULL CHECK (module_type IN ('scanner','signaler','mitigation')),
    manifest jsonb NOT NULL,
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    archive_sha256 text NOT NULL CHECK (archive_sha256 ~ '^[0-9a-f]{64}$'),
    archive_storage text NOT NULL CHECK (archive_storage IN ('control-plane','object-store')),
    archive_key text NOT NULL,
    archive_size_bytes bigint NOT NULL CHECK (archive_size_bytes > 0 AND archive_size_bytes <= 16777216),
    signature text NOT NULL,
    signing_key text NOT NULL CHECK (signing_key ~ '^[0-9a-f]{64}$'),
    license text NOT NULL,
    installed_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, module_id, version)
);
CREATE INDEX modules_org_idx ON modules (org_id, module_id, created_at DESC);

ALTER TABLE scan_artifacts DROP CONSTRAINT IF EXISTS scan_artifacts_kind_check;
ALTER TABLE scan_artifacts ADD CONSTRAINT scan_artifacts_kind_check
    CHECK (kind IN ('input','input-sbom','raw-output','normalized-output','execution-log','error-output','module'));

-- +goose Down
ALTER TABLE scan_artifacts DROP CONSTRAINT IF EXISTS scan_artifacts_kind_check;
ALTER TABLE scan_artifacts ADD CONSTRAINT scan_artifacts_kind_check
    CHECK (kind IN ('input','input-sbom','raw-output','normalized-output','execution-log','error-output'));
DROP INDEX IF EXISTS modules_org_idx;
DROP TABLE IF EXISTS modules;
