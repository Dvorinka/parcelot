-- +goose Up
-- Per-channel severity thresholds and remediation suggestions for GitHub
-- automation. Existing policies keep their configured minimum severity for
-- both pull requests and tracking issues.
ALTER TABLE github_automation_policies
    ADD COLUMN IF NOT EXISTS pr_min_severity text NOT NULL DEFAULT 'high',
    ADD COLUMN IF NOT EXISTS issue_min_severity text NOT NULL DEFAULT 'high',
    ADD COLUMN IF NOT EXISTS fix_suggestions_enabled boolean NOT NULL DEFAULT true;

UPDATE github_automation_policies
SET pr_min_severity = min_severity,
    issue_min_severity = min_severity;

-- +goose Down
ALTER TABLE github_automation_policies
    DROP COLUMN IF EXISTS fix_suggestions_enabled,
    DROP COLUMN IF EXISTS issue_min_severity,
    DROP COLUMN IF EXISTS pr_min_severity;
