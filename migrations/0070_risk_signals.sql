-- +goose Up
-- Typed, org-scoped risk signals with immutable-looking evidence links.
-- Findings gain an explicit kind, reachability evidence tier and free-form
-- source provenance so new scan classes share one explainable schema without
-- changing legacy dependency findings.
CREATE TABLE risk_signals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    signal_id text NOT NULL CHECK (signal_id ~ '^[a-z0-9][a-z0-9._:-]{0,127}$'),
    signal_version text NOT NULL DEFAULT '1.0.0' CHECK (char_length(signal_version) BETWEEN 1 AND 32),
    subject_type text NOT NULL CHECK (subject_type IN ('package','finding','project','artifact','asset')),
    subject_key text NOT NULL CHECK (char_length(subject_key) BETWEEN 1 AND 512),
    severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('critical','high','medium','low','info')),
    confidence text NOT NULL DEFAULT 'unknown' CHECK (confidence IN ('unknown','low','medium','high','confirmed')),
    title text NOT NULL DEFAULT '' CHECK (char_length(title) <= 200),
    explanation text NOT NULL DEFAULT '' CHECK (char_length(explanation) <= 4000),
    license text NOT NULL CHECK (char_length(license) BETWEEN 1 AND 128),
    detail jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, subject_type, subject_key, signal_id, signal_version)
);
CREATE INDEX risk_signals_subject_idx ON risk_signals (org_id, subject_type, subject_key, observed_at DESC);
CREATE INDEX risk_signals_signal_idx ON risk_signals (org_id, signal_id, observed_at DESC);

CREATE TABLE risk_signal_evidence (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    signal_id uuid NOT NULL REFERENCES risk_signals(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    evidence_type text NOT NULL CHECK (evidence_type IN ('finding','scan_run','artifact','advisory','package','project','url','document')),
    evidence_ref text NOT NULL CHECK (char_length(evidence_ref) BETWEEN 1 AND 1024),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
    sha256 text NOT NULL DEFAULT '' CHECK (sha256 = '' OR sha256 ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (signal_id, evidence_type, evidence_ref)
);
CREATE INDEX risk_signal_evidence_org_idx ON risk_signal_evidence (org_id, evidence_type, evidence_ref);

ALTER TABLE scan_findings
    ADD COLUMN IF NOT EXISTS finding_kind text NOT NULL DEFAULT 'dependency_vulnerability' CHECK (char_length(finding_kind) BETWEEN 1 AND 48),
    ADD COLUMN IF NOT EXISTS reachability_tier text NOT NULL DEFAULT 'dependency' CHECK (reachability_tier IN ('dependency','symbol','runtime','unknown')),
    ADD COLUMN IF NOT EXISTS source_provenance jsonb NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX IF NOT EXISTS scan_findings_kind_idx ON scan_findings (org_id, finding_kind);

-- +goose Down
DROP INDEX IF EXISTS scan_findings_kind_idx;
ALTER TABLE scan_findings
    DROP COLUMN IF EXISTS source_provenance,
    DROP COLUMN IF EXISTS reachability_tier,
    DROP COLUMN IF EXISTS finding_kind;
DROP INDEX IF EXISTS risk_signal_evidence_org_idx;
DROP TABLE IF EXISTS risk_signal_evidence;
DROP INDEX IF EXISTS risk_signals_signal_idx;
DROP INDEX IF EXISTS risk_signals_subject_idx;
DROP TABLE IF EXISTS risk_signals;
