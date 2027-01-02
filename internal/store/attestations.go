package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/policy"
)

// ArtifactAttestation is one persisted offline verification record.
type ArtifactAttestation struct {
	ID                    uuid.UUID       `json:"id"`
	OrgID                 uuid.UUID       `json:"org_id"`
	ProjectID             uuid.UUID       `json:"project_id"`
	RegistryImageDigestID *uuid.UUID      `json:"registry_image_digest_id,omitempty"`
	SubjectType           string          `json:"subject_type"`
	SubjectRef            string          `json:"subject_ref"`
	SubjectDigest         string          `json:"subject_digest"`
	AttestationKind       string          `json:"attestation_kind"`
	Status                string          `json:"status"`
	PredicateType         string          `json:"predicate_type"`
	BuilderID             string          `json:"builder_id"`
	SignerIdentity        string          `json:"signer_identity"`
	KeyFingerprint        string          `json:"key_fingerprint"`
	BundleSHA256          string          `json:"bundle_sha256"`
	Evidence              json.RawMessage `json:"evidence"`
	VerifiedAt            time.Time       `json:"verified_at"`
	CreatedBy             *uuid.UUID      `json:"created_by,omitempty"`
	CreatedAt             time.Time       `json:"created_at"`
}

// AttestationFilter filters org-wide attestation listings.
type AttestationFilter struct {
	ProjectID     *uuid.UUID
	Status        string
	Kind          string
	SubjectDigest string
	Limit         int
}

const attestationCols = `a.id, a.org_id, a.project_id, a.registry_image_digest_id, a.subject_type, a.subject_ref, a.subject_digest, a.attestation_kind, a.status, a.predicate_type, a.builder_id, a.signer_identity, a.key_fingerprint, a.bundle_sha256, a.evidence, a.verified_at, a.created_by, a.created_at`

func scanArtifactAttestation(row interface{ Scan(...any) error }) (ArtifactAttestation, error) {
	var r ArtifactAttestation
	err := row.Scan(
		&r.ID, &r.OrgID, &r.ProjectID, &r.RegistryImageDigestID,
		&r.SubjectType, &r.SubjectRef, &r.SubjectDigest, &r.AttestationKind,
		&r.Status, &r.PredicateType, &r.BuilderID, &r.SignerIdentity,
		&r.KeyFingerprint, &r.BundleSHA256, &r.Evidence,
		&r.VerifiedAt, &r.CreatedBy, &r.CreatedAt,
	)
	if err == nil && len(r.Evidence) == 0 {
		r.Evidence = json.RawMessage(`{}`)
	}
	return r, err
}

// RecordAttestation persists one attestation verification outcome.
func (s *Store) RecordAttestation(ctx context.Context, a ArtifactAttestation) (ArtifactAttestation, error) {
	if len(a.Evidence) == 0 {
		a.Evidence = json.RawMessage(`{}`)
	}
	if a.VerifiedAt.IsZero() {
		a.VerifiedAt = time.Now().UTC()
	}
	return scanArtifactAttestation(s.pool.QueryRow(ctx, `
		INSERT INTO artifact_attestations AS a (
			org_id, project_id, registry_image_digest_id, subject_type, subject_ref,
			subject_digest, attestation_kind, status, predicate_type, builder_id,
			signer_identity, key_fingerprint, bundle_sha256, evidence, verified_at, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		RETURNING `+attestationCols,
		a.OrgID, a.ProjectID, a.RegistryImageDigestID, a.SubjectType, a.SubjectRef,
		strings.ToLower(strings.TrimSpace(a.SubjectDigest)), a.AttestationKind, a.Status,
		a.PredicateType, a.BuilderID, a.SignerIdentity, a.KeyFingerprint,
		a.BundleSHA256, string(a.Evidence), a.VerifiedAt, a.CreatedBy,
	))
}

// ListProjectAttestations lists attestations recorded for one project.
func (s *Store) ListProjectAttestations(ctx context.Context, orgID, projectID uuid.UUID, limit int) ([]ArtifactAttestation, error) {
	return s.ListOrgAttestations(ctx, orgID, AttestationFilter{ProjectID: &projectID, Limit: limit})
}

// ListOrgAttestations lists ACL-scoped attestations across an organization.
func (s *Store) ListOrgAttestations(ctx context.Context, orgID uuid.UUID, f AttestationFilter) ([]ArtifactAttestation, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	args := []any{orgID}
	where := "a.org_id = $1"
	if f.ProjectID != nil && *f.ProjectID != uuid.Nil {
		args = append(args, *f.ProjectID)
		where += fmt.Sprintf(" AND a.project_id = $%d", len(args))
	}
	if v := strings.ToLower(strings.TrimSpace(f.Status)); v != "" {
		args = append(args, v)
		where += fmt.Sprintf(" AND a.status = $%d", len(args))
	}
	if v := strings.ToLower(strings.TrimSpace(f.Kind)); v != "" {
		args = append(args, v)
		where += fmt.Sprintf(" AND a.attestation_kind = $%d", len(args))
	}
	if v := strings.ToLower(strings.TrimSpace(f.SubjectDigest)); v != "" {
		args = append(args, v)
		where += fmt.Sprintf(" AND a.subject_digest = $%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "a.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT %s FROM artifact_attestations a
		WHERE %s
		ORDER BY a.created_at DESC
		LIMIT $%d`, attestationCols, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ArtifactAttestation{}
	for rows.Next() {
		r, err := scanArtifactAttestation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ProjectAttestationPolicyRefs returns attestation outcomes and linked image
// digests for org-policy evaluation.
func (s *Store) ProjectAttestationPolicyRefs(ctx context.Context, orgID, projectID uuid.UUID) ([]policy.AttestationRef, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT subject_type, subject_ref, subject_digest, attestation_kind, status
		FROM artifact_attestations
		WHERE org_id = $1 AND project_id = $2
		ORDER BY created_at DESC`, orgID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var refs []policy.AttestationRef
	for rows.Next() {
		var r policy.AttestationRef
		if err := rows.Scan(&r.SubjectType, &r.SubjectRef, &r.SubjectDigest, &r.Kind, &r.Status); err != nil {
			return nil, err
		}
		refs = append(refs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	drows, err := s.pool.Query(ctx, `
		SELECT repository, tag, digest
		FROM registry_image_digests
		WHERE org_id = $1 AND project_id = $2
		ORDER BY resolved_at DESC`, orgID, projectID)
	if err == nil {
		defer drows.Close()
		for drows.Next() {
			var repo, tag, digest string
			if err := drows.Scan(&repo, &tag, &digest); err == nil {
				ref := repo
				if tag != "" {
					ref += ":" + tag
				}
				refs = append(refs, policy.AttestationRef{
					SubjectType:   "image",
					SubjectRef:    ref,
					SubjectDigest: strings.ToLower(strings.TrimSpace(digest)),
					Kind:          "registry_image",
					Status:        "unsigned",
				})
			}
		}
		_ = drows.Err()
	}
	return refs, nil
}
