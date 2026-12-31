-- +goose Up
-- Sandboxed package detonation: opt-in scan type, package archive artifact kind
-- and immutable signed behavioral evidence reports. The control plane verifies
-- worker signatures; no package code executes here.
ALTER TABLE scan_requests DROP CONSTRAINT IF EXISTS scan_requests_scan_type_check;
ALTER TABLE scan_requests ADD CONSTRAINT scan_requests_scan_type_check
    CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence',
        'module','sarif-analysis','generic-findings','csaf-advisory','package-detonation'
    ));

ALTER TABLE scan_artifacts DROP CONSTRAINT IF EXISTS scan_artifacts_kind_check;
ALTER TABLE scan_artifacts ADD CONSTRAINT scan_artifacts_kind_check
    CHECK (kind IN ('input','input-sbom','raw-output','normalized-output','execution-log','error-output','module','package-archive'));

CREATE TABLE detonations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_request_id uuid NOT NULL UNIQUE REFERENCES scan_requests(id) ON DELETE CASCADE,
    package_name text NOT NULL CHECK (char_length(package_name) BETWEEN 1 AND 200),
    package_version text NOT NULL CHECK (char_length(package_version) BETWEEN 1 AND 64),
    ecosystem text NOT NULL CHECK (char_length(ecosystem) BETWEEN 2 AND 32),
    archive_sha256 text NOT NULL CHECK (archive_sha256 ~ '^[0-9a-f]{64}$'),
    network_policy text NOT NULL CHECK (network_policy IN ('none','controlled-egress')),
    status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','cancelling','succeeded','failed','cancelled')),
    report jsonb,
    report_sha256 text NOT NULL DEFAULT '' CHECK (report_sha256 = '' OR report_sha256 ~ '^[0-9a-f]{64}$'),
    signature text NOT NULL DEFAULT '',
    signing_key_sha256 text NOT NULL DEFAULT '' CHECK (signing_key_sha256 = '' OR signing_key_sha256 ~ '^[0-9a-f]{64}$'),
    behavioral_evidence boolean NOT NULL DEFAULT true CHECK (behavioral_evidence),
    block_authority boolean NOT NULL DEFAULT false CHECK (NOT block_authority),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX detonations_org_project_idx ON detonations (org_id, project_id, created_at DESC);
CREATE INDEX detonations_status_idx ON detonations (org_id, status, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS detonations_status_idx;
DROP INDEX IF EXISTS detonations_org_project_idx;
DROP TABLE IF EXISTS detonations;
ALTER TABLE scan_artifacts DROP CONSTRAINT IF EXISTS scan_artifacts_kind_check;
ALTER TABLE scan_artifacts ADD CONSTRAINT scan_artifacts_kind_check
    CHECK (kind IN ('input','input-sbom','raw-output','normalized-output','execution-log','error-output','module'));
ALTER TABLE scan_requests DROP CONSTRAINT IF EXISTS scan_requests_scan_type_check;
ALTER TABLE scan_requests ADD CONSTRAINT scan_requests_scan_type_check
    CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence',
        'module'
    ));
