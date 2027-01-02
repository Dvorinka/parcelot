-- +goose Up
-- Post-quantum cryptographic readiness: CycloneDX 1.6 CBOM assets and snapshots.
CREATE TABLE crypto_readiness_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    target text NOT NULL DEFAULT '',
    crypto_policy text NOT NULL DEFAULT 'hybrid_preferred',
    total_assets integer NOT NULL DEFAULT 0,
    quantum_safe integer NOT NULL DEFAULT 0,
    grover_reduced integer NOT NULL DEFAULT 0,
    quantum_vulnerable_shor integer NOT NULL DEFAULT 0,
    weak_classical integer NOT NULL DEFAULT 0,
    cbom_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    cyclonedx_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX crypto_readiness_snapshots_org_idx ON crypto_readiness_snapshots (org_id, created_at DESC);

CREATE TABLE crypto_assets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    snapshot_id uuid NOT NULL REFERENCES crypto_readiness_snapshots(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    bom_ref text NOT NULL,
    name text NOT NULL,
    asset_type text NOT NULL,
    algorithm text NOT NULL,
    key_size_bits integer NOT NULL DEFAULT 0,
    primitive text NOT NULL DEFAULT 'unknown',
    file_path text NOT NULL,
    line_number integer NOT NULL DEFAULT 0,
    quantum_risk text NOT NULL CHECK (quantum_risk IN ('quantum_safe','grover_reduced','quantum_vulnerable_shor','weak_classical')),
    migration_hint text NOT NULL DEFAULT '',
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX crypto_assets_org_risk_idx ON crypto_assets (org_id, quantum_risk);
CREATE INDEX crypto_assets_snapshot_idx ON crypto_assets (snapshot_id);

-- +goose Down
DROP INDEX IF EXISTS crypto_assets_snapshot_idx;
DROP INDEX IF EXISTS crypto_assets_org_risk_idx;
DROP TABLE IF EXISTS crypto_assets;
DROP INDEX IF EXISTS crypto_readiness_snapshots_org_idx;
DROP TABLE IF EXISTS crypto_readiness_snapshots;
