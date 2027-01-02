-- +goose Up
-- Covering index to eliminate 100k per-row scan_packages B-tree lookups during
-- portfolio findings/packages/advisories queries (see docs/operations/performance.md).
CREATE INDEX IF NOT EXISTS scan_packages_org_run_purl_path_inc_groups_idx
    ON scan_packages (org_id, scan_run_id, purl, source_path)
    INCLUDE (dependency_groups);

-- Widen dependency_packages.ecosystem CHECK so Wave 1 (swift, hex, conan, julia,
-- cran, hackage, helm, cocoapods, carthage) and Wave 2 (nix, conda, cpan, bazel,
-- sbt) ecosystems persist without SQLSTATE 23514.
ALTER TABLE dependency_packages DROP CONSTRAINT IF EXISTS dependency_packages_ecosystem_check;
ALTER TABLE dependency_packages ADD CONSTRAINT dependency_packages_ecosystem_check
    CHECK (char_length(ecosystem) BETWEEN 1 AND 32);

-- +goose Down
ALTER TABLE dependency_packages DROP CONSTRAINT IF EXISTS dependency_packages_ecosystem_check;
ALTER TABLE dependency_packages ADD CONSTRAINT dependency_packages_ecosystem_check
    CHECK (ecosystem IN ('npm','golang','pypi','cargo','gem','composer','maven','nuget','pub','docker','githubactions','terraform'));
DROP INDEX IF EXISTS scan_packages_org_run_purl_path_inc_groups_idx;
