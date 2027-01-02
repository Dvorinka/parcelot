-- +goose Up
-- Instance-wide persisted runtime setting overrides. Secret values are sealed
-- with PARCELOT_SECRET_KEY and never returned by read APIs; non-secret values
-- live in value. Effective precedence is override > ENV > schema default.
CREATE TABLE instance_settings (
    key text PRIMARY KEY CHECK (key ~ '^[a-z0-9][a-z0-9._-]{1,120}$'),
    value text NOT NULL DEFAULT '',
    is_secret boolean NOT NULL DEFAULT false,
    encrypted_value bytea,
    nonce bytea,
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (is_secret = false OR (encrypted_value IS NOT NULL AND nonce IS NOT NULL)),
    CHECK (is_secret = true OR encrypted_value IS NULL)
);

-- +goose Down
DROP TABLE IF EXISTS instance_settings;
