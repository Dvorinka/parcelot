-- +goose Up
-- Composite, partial, and covering indexes for hot portfolio, board, queue,
-- and latest-evidence queries.
CREATE INDEX IF NOT EXISTS scan_evidence_org_type_default_latest_idx
    ON scan_evidence (org_id, scan_type, project_id, finished_at DESC, created_at DESC)
    WHERE on_default_branch;

CREATE INDEX IF NOT EXISTS scan_findings_org_run_identity_idx
    ON scan_findings (org_id, scan_run_id, package_purl, vulnerability_id, source_path);

CREATE INDEX IF NOT EXISTS scan_packages_run_purl_path_groups_idx
    ON scan_packages (scan_run_id, purl, source_path)
    INCLUDE (dependency_groups);

CREATE INDEX IF NOT EXISTS intelligence_matches_org_finding_item_idx
    ON intelligence_matches (org_id, scan_finding_id, intelligence_item_id);

CREATE INDEX IF NOT EXISTS finding_assessments_org_proj_active_idx
    ON finding_assessments (org_id, project_id, vulnerability_id, package_purl, source_path);

CREATE INDEX IF NOT EXISTS github_automation_items_open_proj_kind_idx
    ON github_automation_items (project_id, kind, updated_at DESC)
    WHERE status = 'open';

CREATE INDEX IF NOT EXISTS jobs_org_status_type_idx
    ON jobs (org_id, status, type);

CREATE INDEX IF NOT EXISTS repository_snapshots_org_proj_latest_idx
    ON repository_snapshots (org_id, project_id, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS repository_snapshots_org_proj_latest_idx;
DROP INDEX IF EXISTS jobs_org_status_type_idx;
DROP INDEX IF EXISTS github_automation_items_open_proj_kind_idx;
DROP INDEX IF EXISTS finding_assessments_org_proj_active_idx;
DROP INDEX IF EXISTS intelligence_matches_org_finding_item_idx;
DROP INDEX IF EXISTS scan_packages_run_purl_path_groups_idx;
DROP INDEX IF EXISTS scan_findings_org_run_identity_idx;
DROP INDEX IF EXISTS scan_evidence_org_type_default_latest_idx;
