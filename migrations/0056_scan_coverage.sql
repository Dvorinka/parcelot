-- +goose Up
-- Structured file coverage from CI scans. A corrupt or unreadable lockfile must
-- never leave a project looking clean, so the normalized evidence records the
-- failed/skipped files and their count. Existing evidence predates coverage and
-- defaults to zero incomplete files.
ALTER TABLE scan_evidence
    ADD COLUMN coverage jsonb NOT NULL DEFAULT '{"files_read":0,"files_skipped":0,"files_failed":0,"skipped":[],"failed":[]}'::jsonb,
    ADD COLUMN incomplete_file_count integer NOT NULL DEFAULT 0 CHECK (incomplete_file_count >= 0);

-- +goose Down
ALTER TABLE scan_evidence
    DROP COLUMN IF EXISTS incomplete_file_count,
    DROP COLUMN IF EXISTS coverage;
