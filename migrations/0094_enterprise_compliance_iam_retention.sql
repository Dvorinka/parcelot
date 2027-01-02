-- +goose Up
-- Phase 27/28: data retention & legal holds, custom RBAC roles, and org IP/session/quota access policies.
CREATE TABLE IF NOT EXISTS org_legal_holds (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name        text NOT NULL,
    reason      text NOT NULL DEFAULT '',
    scope       text NOT NULL DEFAULT 'all' CHECK (scope IN ('all','audit','scans','evidence')),
    active      boolean NOT NULL DEFAULT true,
    created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    released_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz
);

CREATE INDEX IF NOT EXISTS org_legal_holds_org_active_idx
    ON org_legal_holds (org_id, active) WHERE active;

CREATE TABLE IF NOT EXISTS retention_runs (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id                  uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    dry_run                 boolean NOT NULL DEFAULT true,
    retention_days          int NOT NULL DEFAULT 365,
    deleted_counts          jsonb NOT NULL DEFAULT '{}'::jsonb,
    skipped_due_to_legal_hold boolean NOT NULL DEFAULT false,
    actor_id                uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at              timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custom_roles (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name        text NOT NULL,
    description text NOT NULL DEFAULT '',
    permissions text[] NOT NULL DEFAULT '{}'::text[],
    created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS org_access_policies (
    org_id            uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    allowed_cidrs     text[] NOT NULL DEFAULT '{}'::text[],
    max_session_hours int NOT NULL DEFAULT 168 CHECK (max_session_hours BETWEEN 1 AND 720),
    api_rate_limit_rpm int NOT NULL DEFAULT 0 CHECK (api_rate_limit_rpm BETWEEN 0 AND 100000),
    break_glass_audit boolean NOT NULL DEFAULT true,
    updated_by        uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at        timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS org_access_policies;
DROP TABLE IF EXISTS custom_roles;
DROP TABLE IF EXISTS retention_runs;
DROP TABLE IF EXISTS org_legal_holds;
