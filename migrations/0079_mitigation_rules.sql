-- +goose Up
-- Approval-gated virtual patch rules generated from advisory version evidence
-- and operator request signatures. New rules start as draft log-only rules and
-- never auto-enable.
CREATE TABLE mitigation_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    rule_id bigint NOT NULL CHECK (rule_id > 0),
    rule_name text NOT NULL CHECK (char_length(rule_name) BETWEEN 1 AND 160),
    vulnerability_id text NOT NULL CHECK (char_length(vulnerability_id) BETWEEN 1 AND 128),
    package_name text NOT NULL CHECK (char_length(package_name) BETWEEN 1 AND 256),
    ecosystem text NOT NULL DEFAULT '' CHECK (char_length(ecosystem) <= 32),
    installed_version text NOT NULL CHECK (char_length(installed_version) <= 64),
    fixed_version text NOT NULL CHECK (char_length(fixed_version) <= 64),
    affected_range text NOT NULL DEFAULT '' CHECK (char_length(affected_range) <= 256),
    engine text NOT NULL CHECK (engine IN ('coraza','modsecurity','nginx-ingress')),
    mode text NOT NULL CHECK (mode IN ('log_only','block')),
    log_only boolean NOT NULL DEFAULT true,
    target text NOT NULL CHECK (char_length(target) BETWEEN 1 AND 64),
    pattern text NOT NULL CHECK (char_length(pattern) BETWEEN 1 AND 1024),
    seclang text NOT NULL,
    ingress_annotations jsonb NOT NULL DEFAULT '{}'::jsonb,
    version_evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','expired','revoked')),
    expires_at timestamptz NOT NULL,
    requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
    approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
    revoked_by uuid REFERENCES users(id) ON DELETE SET NULL,
    decision_note text NOT NULL DEFAULT '' CHECK (char_length(decision_note) <= 1000),
    created_at timestamptz NOT NULL DEFAULT now(),
    approved_at timestamptz,
    revoked_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (approved_by IS NULL OR requested_by IS NULL OR approved_by <> requested_by),
    CHECK (status <> 'active' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);
CREATE INDEX mitigation_rules_org_status_idx ON mitigation_rules (org_id, status, expires_at);
CREATE INDEX mitigation_rules_org_project_idx ON mitigation_rules (org_id, project_id, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS mitigation_rules_org_project_idx;
DROP INDEX IF EXISTS mitigation_rules_org_status_idx;
DROP TABLE IF EXISTS mitigation_rules;
