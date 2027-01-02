-- +goose Up
-- Unified security finding policy action rules and reversible quarantine flags.
-- Quarantine never deletes raw artifacts or findings.
CREATE TABLE security_policy_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    category text NOT NULL,
    environment text NOT NULL CHECK (environment IN ('all','dev','ci','staging','production')),
    min_severity text NOT NULL CHECK (min_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
    action text NOT NULL CHECK (action IN ('notify','warn','block_install','fail_gate','quarantine_flag')),
    enabled boolean NOT NULL DEFAULT true,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, category, environment, action)
);
CREATE INDEX security_policy_rules_org_idx ON security_policy_rules (org_id, category, environment);

CREATE TABLE finding_quarantines (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_ref_type text NOT NULL CHECK (finding_ref_type IN ('scan_finding','ingested_finding','malware_finding','threat_indicator','attack_surface')),
    finding_ref_id text NOT NULL,
    category text NOT NULL,
    subject text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','released')),
    reason text NOT NULL DEFAULT '',
    quarantined_by uuid REFERENCES users(id) ON DELETE SET NULL,
    released_by uuid REFERENCES users(id) ON DELETE SET NULL,
    release_reason text NOT NULL DEFAULT '',
    quarantined_at timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz
);
CREATE INDEX finding_quarantines_org_project_idx ON finding_quarantines (org_id, project_id, status, quarantined_at DESC);

-- +goose Down
DROP INDEX IF EXISTS finding_quarantines_org_project_idx;
DROP TABLE IF EXISTS finding_quarantines;
DROP INDEX IF EXISTS security_policy_rules_org_idx;
DROP TABLE IF EXISTS security_policy_rules;
