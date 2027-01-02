-- +goose Up
-- Opt-in, scope-verified, kill-switch guarded attack-surface scanner modules.
CREATE TABLE attack_surface_settings (
    org_id uuid PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    kill_switch boolean NOT NULL DEFAULT false,
    user_agent text NOT NULL DEFAULT 'Parcelot-AttackSurface/2.4.0',
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE attack_surface_scopes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    target text NOT NULL,
    target_type text NOT NULL CHECK (target_type IN ('domain','url')),
    verified boolean NOT NULL DEFAULT false,
    verification_token text NOT NULL DEFAULT '',
    verified_at timestamptz,
    expires_at timestamptz NOT NULL,
    rate_limit_rpm integer NOT NULL DEFAULT 30 CHECK (rate_limit_rpm >= 1 AND rate_limit_rpm <= 600),
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, target)
);
CREATE INDEX attack_surface_scopes_org_idx ON attack_surface_scopes (org_id, created_at DESC);

CREATE TABLE attack_surface_scans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id uuid NOT NULL REFERENCES attack_surface_scopes(id) ON DELETE CASCADE,
    target text NOT NULL,
    modules text[] NOT NULL DEFAULT '{}'::text[],
    status text NOT NULL CHECK (status IN ('succeeded','failed','blocked')),
    findings jsonb NOT NULL DEFAULT '[]'::jsonb,
    report_markdown text NOT NULL DEFAULT '',
    finding_count integer NOT NULL DEFAULT 0,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX attack_surface_scans_org_idx ON attack_surface_scans (org_id, finished_at DESC);

-- +goose Down
DROP INDEX IF EXISTS attack_surface_scans_org_idx;
DROP TABLE IF EXISTS attack_surface_scans;
DROP INDEX IF EXISTS attack_surface_scopes_org_idx;
DROP TABLE IF EXISTS attack_surface_scopes;
DROP TABLE IF EXISTS attack_surface_settings;
