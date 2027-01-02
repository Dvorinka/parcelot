-- +goose Up
-- Repository posture audits and deterministic CI/CD workflow hardening findings.
CREATE TABLE repo_posture_audits (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    repository text NOT NULL,
    score integer NOT NULL DEFAULT 0,
    report_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX repo_posture_audits_org_idx ON repo_posture_audits (org_id, created_at DESC);

CREATE TABLE cicd_findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    rule_id text NOT NULL,
    severity text NOT NULL,
    file_path text NOT NULL,
    line_number integer NOT NULL DEFAULT 0,
    title text NOT NULL,
    detail text NOT NULL,
    remediation text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cicd_findings_org_idx ON cicd_findings (org_id, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS cicd_findings_org_idx;
DROP TABLE IF EXISTS cicd_findings;
DROP INDEX IF EXISTS repo_posture_audits_org_idx;
DROP TABLE IF EXISTS repo_posture_audits;
