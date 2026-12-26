-- +goose Up
-- Per-user Board remediation plans persisted across sessions and reloads.
-- Items are bounded to the Board's 50-entry ceiling and validated by the API.
CREATE TABLE board_plans (
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    items jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(items) = 'array' AND jsonb_array_length(items) <= 50),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);

-- +goose Down
DROP TABLE IF EXISTS board_plans;
