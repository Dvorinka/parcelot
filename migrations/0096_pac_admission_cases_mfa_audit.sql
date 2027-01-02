-- +goose Up
-- Phase 30 remainder: policy-as-code + K8s admission gate, MCP gateway policies,
-- security cases, MFA/passkeys/step-up, and tamper-evident audit hash chain.
CREATE TABLE IF NOT EXISTS policy_bundles (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name        text NOT NULL,
    version     text NOT NULL DEFAULT '1',
    format      text NOT NULL DEFAULT 'json' CHECK (format IN ('json','yaml')),
    spec_json   jsonb NOT NULL DEFAULT '{}'::jsonb,
    fail_mode   text NOT NULL DEFAULT 'fail_closed' CHECK (fail_mode IN ('fail_closed','fail_open')),
    enabled     boolean NOT NULL DEFAULT true,
    created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS admission_evaluations (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    cluster_name  text NOT NULL DEFAULT '',
    namespace     text NOT NULL DEFAULT 'default',
    workload_name text NOT NULL DEFAULT '',
    image_digests text[] NOT NULL DEFAULT '{}'::text[],
    allowed       boolean NOT NULL,
    fail_mode     text NOT NULL DEFAULT 'fail_closed',
    reasons       jsonb NOT NULL DEFAULT '[]'::jsonb,
    exemption_id  text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mcp_gateway_policies (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    server_name   text NOT NULL,
    allowed_tools text[] NOT NULL DEFAULT '{}'::text[],
    denied_tools  text[] NOT NULL DEFAULT '{}'::text[],
    max_rpm       int NOT NULL DEFAULT 60,
    require_aarts boolean NOT NULL DEFAULT true,
    enabled       boolean NOT NULL DEFAULT true,
    updated_by    uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, server_name)
);

CREATE TABLE IF NOT EXISTS security_cases (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id        uuid REFERENCES projects(id) ON DELETE SET NULL,
    title             text NOT NULL,
    description       text NOT NULL DEFAULT '',
    severity          text NOT NULL DEFAULT 'MEDIUM',
    status            text NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','mitigated','resolved','closed')),
    assignee_id       uuid REFERENCES users(id) ON DELETE SET NULL,
    sla_due_at        timestamptz,
    finding_refs      jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    external_tracker  text NOT NULL DEFAULT '',
    external_ref      text NOT NULL DEFAULT '',
    created_by        uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS security_cases_org_status_idx
    ON security_cases (org_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS security_case_comments (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    case_id    uuid NOT NULL REFERENCES security_cases(id) ON DELETE CASCADE,
    author_id  uuid REFERENCES users(id) ON DELETE SET NULL,
    body       text NOT NULL,
    event_type text NOT NULL DEFAULT 'comment',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_mfa_methods (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id              uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id               uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    kind                 text NOT NULL CHECK (kind IN ('totp','passkey')),
    label                text NOT NULL DEFAULT '',
    secret_ciphertext    bytea,
    secret_nonce         bytea,
    credential_id        text NOT NULL DEFAULT '',
    public_key_cose      bytea,
    sign_count           bigint NOT NULL DEFAULT 0,
    recovery_code_hashes text[] NOT NULL DEFAULT '{}'::text[],
    enabled              boolean NOT NULL DEFAULT false,
    last_used_at         timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_stepup_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_sha256 text NOT NULL UNIQUE,
    purpose      text NOT NULL DEFAULT 'high_risk_approval',
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS chain_seq  bigint,
    ADD COLUMN IF NOT EXISTS prev_hash  text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS entry_hash text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS audit_events_org_chain_seq_idx
    ON audit_events (org_id, chain_seq DESC) WHERE chain_seq IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS audit_events_org_chain_seq_idx;
ALTER TABLE audit_events
    DROP COLUMN IF EXISTS entry_hash,
    DROP COLUMN IF EXISTS prev_hash,
    DROP COLUMN IF EXISTS chain_seq;
DROP TABLE IF EXISTS user_stepup_tokens;
DROP TABLE IF EXISTS user_mfa_methods;
DROP TABLE IF EXISTS security_case_comments;
DROP TABLE IF EXISTS security_cases;
DROP TABLE IF EXISTS mcp_gateway_policies;
DROP TABLE IF EXISTS admission_evaluations;
DROP TABLE IF EXISTS policy_bundles;
