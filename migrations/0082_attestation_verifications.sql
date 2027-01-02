-- +goose Up
-- Offline Sigstore/Cosign/SLSA/SBOM attestation verification records and
-- organization policy gates requiring verified provenance or SBOM attestations.
CREATE TABLE artifact_attestations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    registry_image_digest_id uuid REFERENCES registry_image_digests(id) ON DELETE SET NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('image','release','artifact')),
    subject_ref text NOT NULL,
    subject_digest text NOT NULL CHECK (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
    attestation_kind text NOT NULL CHECK (attestation_kind IN ('cosign_signature','slsa_provenance','sbom_attestation')),
    status text NOT NULL CHECK (status IN ('verified','unverified','invalid','unsigned')),
    predicate_type text NOT NULL DEFAULT '',
    builder_id text NOT NULL DEFAULT '',
    signer_identity text NOT NULL DEFAULT '',
    key_fingerprint text NOT NULL DEFAULT '',
    bundle_sha256 text NOT NULL DEFAULT '',
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    verified_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX artifact_attestations_org_project_idx
    ON artifact_attestations (org_id, project_id, created_at DESC);
CREATE INDEX artifact_attestations_org_digest_idx
    ON artifact_attestations (org_id, subject_digest);

ALTER TABLE org_policies
    ADD COLUMN require_verified_provenance boolean NOT NULL DEFAULT false,
    ADD COLUMN require_sbom_attestation boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE org_policies
    DROP COLUMN IF EXISTS require_sbom_attestation,
    DROP COLUMN IF EXISTS require_verified_provenance;
DROP INDEX IF EXISTS artifact_attestations_org_digest_idx;
DROP INDEX IF EXISTS artifact_attestations_org_project_idx;
DROP TABLE IF EXISTS artifact_attestations;
