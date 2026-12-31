-- +goose Up
-- Optional AI provider connections, org/project use-case policies with
-- token/cost budgets, and an append-only usage ledger. No AI provider or
-- call is active by default; every row is tenant scoped and API keys are
-- sealed by the application under PARCELOT_SECRET_KEY.
CREATE TABLE ai_providers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    preset text NOT NULL DEFAULT '' CHECK (char_length(preset) <= 80),
    protocol text NOT NULL CHECK (protocol IN ('openai-compatible', 'anthropic', 'gemini', 'azure-openai')),
    base_url text NOT NULL CHECK (char_length(base_url) BETWEEN 1 AND 2048),
    api_key_ciphertext bytea NOT NULL DEFAULT ''::bytea,
    api_key_nonce bytea NOT NULL DEFAULT ''::bytea,
    model text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 200),
    api_version text NOT NULL DEFAULT '' CHECK (char_length(api_version) <= 80),
    enabled boolean NOT NULL DEFAULT true,
    status text NOT NULL DEFAULT 'untested' CHECK (status IN ('untested', 'ok', 'error', 'disabled')),
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 1000),
    last_tested_at timestamptz,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name)
);
CREATE INDEX ai_providers_org_idx ON ai_providers (org_id, created_at, id);

CREATE TABLE ai_policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    all_projects boolean NOT NULL DEFAULT false,
    use_cases text[] NOT NULL DEFAULT '{}',
    model_overrides jsonb NOT NULL DEFAULT '{}'::jsonb,
    daily_token_limit bigint NOT NULL DEFAULT 0 CHECK (daily_token_limit >= 0),
    monthly_token_limit bigint NOT NULL DEFAULT 0 CHECK (monthly_token_limit >= 0),
    daily_cost_micros_limit bigint NOT NULL DEFAULT 0 CHECK (daily_cost_micros_limit >= 0),
    monthly_cost_micros_limit bigint NOT NULL DEFAULT 0 CHECK (monthly_cost_micros_limit >= 0),
    hard_stop boolean NOT NULL DEFAULT true,
    alert_threshold double precision NOT NULL DEFAULT 0.8 CHECK (alert_threshold > 0 AND alert_threshold <= 1),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (project_id IS NULL OR all_projects = false)
);
CREATE UNIQUE INDEX ai_policies_scope_idx
    ON ai_policies (org_id, COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid));
CREATE INDEX ai_policies_org_idx ON ai_policies (org_id, project_id);

CREATE TABLE ai_usage (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    provider_id uuid REFERENCES ai_providers(id) ON DELETE SET NULL,
    project_id uuid REFERENCES projects(id) ON DELETE SET NULL,
    use_case text NOT NULL CHECK (char_length(use_case) BETWEEN 1 AND 80),
    model text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 200),
    protocol text NOT NULL DEFAULT '' CHECK (char_length(protocol) <= 40),
    input_tokens bigint NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens bigint NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cached_input_tokens bigint NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0),
    reasoning_tokens bigint NOT NULL DEFAULT 0 CHECK (reasoning_tokens >= 0),
    cost_micros bigint NOT NULL DEFAULT 0 CHECK (cost_micros >= 0),
    cost_known boolean NOT NULL DEFAULT false,
    pricing_version text NOT NULL DEFAULT '' CHECK (char_length(pricing_version) <= 80),
    status text NOT NULL CHECK (status IN ('ok', 'error', 'blocked')),
    http_status int NOT NULL DEFAULT 0 CHECK (http_status >= 0),
    latency_ms int NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    error text NOT NULL DEFAULT '' CHECK (char_length(error) <= 1000),
    provider_request_id text NOT NULL DEFAULT '' CHECK (char_length(provider_request_id) <= 200),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_usage_org_created_idx ON ai_usage (org_id, created_at DESC);
CREATE INDEX ai_usage_org_project_created_idx ON ai_usage (org_id, project_id, created_at DESC);
CREATE INDEX ai_usage_org_use_case_created_idx ON ai_usage (org_id, use_case, created_at DESC);
CREATE INDEX ai_usage_provider_idx ON ai_usage (provider_id, created_at DESC) WHERE provider_id IS NOT NULL;

-- +goose Down
DROP TABLE IF EXISTS ai_usage;
DROP TABLE IF EXISTS ai_policies;
DROP TABLE IF EXISTS ai_providers;
