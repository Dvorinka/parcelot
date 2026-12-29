-- +goose Up
-- Weakness classification from upstream advisories (CISA KEV cwes, NVD
-- weaknesses, GitHub advisory cwes, OSV database_specific cwe_ids). IDs are
-- canonicalized to CWE-<n> in the intelligence parser; the embedded CWE
-- reference pack resolves names and descriptions offline.
ALTER TABLE intelligence_items
    ADD COLUMN cwes text[] NOT NULL DEFAULT '{}';
CREATE INDEX intelligence_items_cwes_gin_idx ON intelligence_items USING GIN (cwes);

-- +goose Down
ALTER TABLE intelligence_items DROP COLUMN IF EXISTS cwes;
