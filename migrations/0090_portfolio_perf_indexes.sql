-- +goose Up
-- Measured 200-project / 100k-finding portfolio query indexes (see docs/operations/performance.md).
CREATE INDEX IF NOT EXISTS github_automation_items_open_org_proj_kind_idx
    ON github_automation_items (org_id, project_id, kind, updated_at DESC)
    INCLUDE (package_name, source_path, vulnerability_ids, external_url, external_number)
    WHERE status = 'open';

CREATE INDEX IF NOT EXISTS scan_evidence_org_type_branch_order_idx
    ON scan_evidence (org_id, scan_type, project_id, finished_at DESC, created_at DESC)
    INCLUDE (scan_run_id)
    WHERE on_default_branch;

CREATE INDEX IF NOT EXISTS scan_findings_org_run_pkg_idx
    ON scan_findings (org_id, scan_run_id, package_name, package_version, source_path);

CREATE INDEX IF NOT EXISTS scan_findings_org_run_vuln_idx
    ON scan_findings (org_id, scan_run_id, vulnerability_id);

CREATE INDEX IF NOT EXISTS finding_assessments_active_lookup_idx
    ON finding_assessments (org_id, project_id, vulnerability_id, package_purl, source_path, updated_at DESC);

-- +goose Down
DROP INDEX IF EXISTS finding_assessments_active_lookup_idx;
DROP INDEX IF EXISTS scan_findings_org_run_vuln_idx;
DROP INDEX IF EXISTS scan_findings_org_run_pkg_idx;
DROP INDEX IF EXISTS scan_evidence_org_type_branch_order_idx;
DROP INDEX IF EXISTS github_automation_items_open_org_proj_kind_idx;
