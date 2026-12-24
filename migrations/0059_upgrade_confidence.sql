-- +goose Up
-- Upgrade confidence facts: cache public package registry release timestamps
-- so the control plane can show target release age without re-fetching on
-- every request. Facts only; unknown stays NULL.
CREATE TABLE package_release_meta (
    ecosystem text NOT NULL,
    package_name text NOT NULL,
    version text NOT NULL,
    released_at timestamptz,
    source text NOT NULL DEFAULT '',
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (ecosystem, package_name, version)
);

CREATE INDEX package_release_meta_fetched_idx ON package_release_meta (fetched_at);

-- +goose Down
DROP TABLE IF EXISTS package_release_meta;
