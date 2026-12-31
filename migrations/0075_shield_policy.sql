-- +goose Up
-- Organization shield policy (allow/block lists, signal-to-policy mapping and
-- dev/CI/prod environment profiles) plus scoped, expiring, dual-control
-- exceptions consumed by install-gate evaluation.
CREATE TABLE shield_policies (
    org_id uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    policy jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE shield_exceptions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    ecosystem text NOT NULL DEFAULT '' CHECK (char_length(ecosystem) <= 32),
    package_name text NOT NULL CHECK (char_length(package_name) BETWEEN 1 AND 214),
    version text NOT NULL DEFAULT '' CHECK (char_length(version) <= 128),
    environment text NOT NULL DEFAULT 'all' CHECK (environment IN ('all','dev','ci','prod')),
    signal_id text NOT NULL DEFAULT '' CHECK (char_length(signal_id) <= 128),
    effect text NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow','warn')),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1000),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','rejected','revoked','expired')),
    requested_by uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
    decision_note text NOT NULL DEFAULT '' CHECK (char_length(decision_note) <= 1000),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    approved_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (approved_by IS NULL OR approved_by <> requested_by),
    CHECK (status <> 'active' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);
CREATE INDEX shield_exceptions_org_status_idx ON shield_exceptions (org_id, status, expires_at);
CREATE INDEX shield_exceptions_org_package_idx ON shield_exceptions (org_id, package_name, ecosystem);

-- +goose Down
DROP INDEX IF EXISTS shield_exceptions_org_package_idx;
DROP INDEX IF EXISTS shield_exceptions_org_status_idx;
DROP TABLE IF EXISTS shield_exceptions;
DROP TABLE IF EXISTS shield_policies;
