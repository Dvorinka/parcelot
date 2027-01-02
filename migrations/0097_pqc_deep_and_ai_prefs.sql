-- +goose Up
-- Wave 7: PQC live TLS probes, quantum standards watch, and per-user AI preferences.
CREATE TABLE IF NOT EXISTS pqc_live_probes (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    host           text NOT NULL,
    port           int NOT NULL DEFAULT 443,
    tls_version    text NOT NULL DEFAULT '',
    cipher_suite   text NOT NULL DEFAULT '',
    curve_id       int NOT NULL DEFAULT 0,
    curve_name     text NOT NULL DEFAULT '',
    hybrid_pqc     boolean NOT NULL DEFAULT false,
    cert_algorithm text NOT NULL DEFAULT '',
    cert_bits      int NOT NULL DEFAULT 0,
    cert_not_after timestamptz,
    error          text NOT NULL DEFAULT '',
    probed_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS pqc_live_probes_org_probed_idx
    ON pqc_live_probes (org_id, probed_at DESC);

CREATE TABLE IF NOT EXISTS pqc_standards_watch (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    standard_id    text NOT NULL,
    title          text NOT NULL,
    authority      text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'tracking',
    effective_year int NOT NULL DEFAULT 0,
    summary        text NOT NULL DEFAULT '',
    source_url     text NOT NULL DEFAULT '',
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, standard_id)
);

CREATE TABLE IF NOT EXISTS user_ai_preferences (
    user_id          uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    org_id           uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    ai_opt_out       boolean NOT NULL DEFAULT false,
    default_use_case text NOT NULL DEFAULT '',
    preferred_model  text NOT NULL DEFAULT '',
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS user_ai_preferences;
DROP TABLE IF EXISTS pqc_standards_watch;
DROP TABLE IF EXISTS pqc_live_probes;
