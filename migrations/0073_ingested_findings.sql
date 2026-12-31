-- +goose Up
-- Generic external document ingestion (SARIF 2.1.0, generic finding JSON,
-- CSAF 2.0): normalized findings pinned to one imported scan run with raw
-- artifact preservation, deterministic dedupe keys and engine provenance.
CREATE TABLE ingested_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_request_id uuid NOT NULL REFERENCES scan_requests(id) ON DELETE CASCADE,
    scan_run_id uuid NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    source_format text NOT NULL CHECK (source_format IN ('sarif','generic','csaf')),
    engine_name text NOT NULL,
    engine_version text NOT NULL DEFAULT '',
    engine_config_sha256 text NOT NULL CHECK (engine_config_sha256 ~ '^[0-9a-f]{64}$'),
    dedupe_key text NOT NULL CHECK (dedupe_key ~ '^[0-9a-f]{64}$'),
    rule_id text NOT NULL,
    title text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
    message text NOT NULL DEFAULT '',
    source_path text NOT NULL DEFAULT '',
    start_line integer NOT NULL DEFAULT 0 CHECK (start_line >= 0),
    end_line integer NOT NULL DEFAULT 0 CHECK (end_line >= 0),
    start_column integer NOT NULL DEFAULT 0 CHECK (start_column >= 0),
    end_column integer NOT NULL DEFAULT 0 CHECK (end_column >= 0),
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    properties jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scan_run_id, dedupe_key)
);
CREATE INDEX ingested_findings_project_idx ON ingested_findings (org_id, project_id, created_at DESC);
CREATE INDEX ingested_findings_request_idx ON ingested_findings (scan_request_id, created_at);

ALTER TABLE scan_requests DROP CONSTRAINT IF EXISTS scan_requests_scan_type_check;
ALTER TABLE scan_requests ADD CONSTRAINT scan_requests_scan_type_check
    CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence',
        'module','sarif-analysis','generic-findings','csaf-advisory'
    ));

-- +goose Down
ALTER TABLE scan_requests DROP CONSTRAINT IF EXISTS scan_requests_scan_type_check;
ALTER TABLE scan_requests ADD CONSTRAINT scan_requests_scan_type_check
    CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence',
        'module'
    ));
DROP INDEX IF EXISTS ingested_findings_request_idx;
DROP INDEX IF EXISTS ingested_findings_project_idx;
DROP TABLE IF EXISTS ingested_findings;
