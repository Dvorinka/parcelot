-- +goose Up
-- AI-BOM component inventory and MCP/skill security findings.
CREATE TABLE aibom_components (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    bom_ref text NOT NULL,
    component_type text NOT NULL CHECK (component_type IN ('sdk','model','mcp_server','skill')),
    name text NOT NULL,
    file_path text NOT NULL,
    format text NOT NULL DEFAULT '',
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX aibom_components_org_idx ON aibom_components (org_id, created_at DESC);

CREATE TABLE aibom_findings (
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
CREATE INDEX aibom_findings_org_idx ON aibom_findings (org_id, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS aibom_findings_org_idx;
DROP TABLE IF EXISTS aibom_findings;
DROP INDEX IF EXISTS aibom_components_org_idx;
DROP TABLE IF EXISTS aibom_components;
