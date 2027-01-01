package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/attestation"
	"github.com/dvorinka/parcelot/internal/store"
)

type verifyAttestationRequest struct {
	SubjectType           string          `json:"subject_type"`
	SubjectRef            string          `json:"subject_ref"`
	SubjectDigest         string          `json:"subject_digest"`
	RegistryImageDigestID *string         `json:"registry_image_digest_id,omitempty"`
	BundleJSON            json.RawMessage `json:"bundle_json,omitempty"`
	DSSEEnvelopeJSON      json.RawMessage `json:"dsse_envelope_json,omitempty"`
	CosignSignature       string          `json:"cosign_signature,omitempty"`
	CosignPayload         string          `json:"cosign_payload,omitempty"`
	PublicKeyPEM          string          `json:"public_key_pem,omitempty"`
	CertificatePEM        string          `json:"certificate_pem,omitempty"`
	TrustedRootPEM        string          `json:"trusted_root_pem,omitempty"`
}

func (s *Server) verifyProjectAttestation(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, attestation.MaxPayloadBytes+(1<<20))
	var req verifyAttestationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid attestation payload")
		return
	}
	subjectType := strings.ToLower(strings.TrimSpace(req.SubjectType))
	if subjectType == "" {
		subjectType = "image"
	}
	switch subjectType {
	case "image", "release", "artifact":
	default:
		fail(c, http.StatusBadRequest, "invalid_subject_type", "subject_type must be image, release, or artifact")
		return
	}
	subjectRef := strings.TrimSpace(req.SubjectRef)
	if subjectRef == "" || len(subjectRef) > 1024 {
		fail(c, http.StatusBadRequest, "invalid_subject_ref", "subject_ref must be 1..1024 characters")
		return
	}
	var regDigestID *uuid.UUID
	if req.RegistryImageDigestID != nil && strings.TrimSpace(*req.RegistryImageDigestID) != "" {
		parsed, err := uuid.Parse(strings.TrimSpace(*req.RegistryImageDigestID))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_registry_image_digest_id", "registry_image_digest_id must be a uuid")
			return
		}
		regDigestID = &parsed
	}
	res := attestation.Verify(attestation.VerifyInput{
		SubjectRef:       subjectRef,
		SubjectDigest:    req.SubjectDigest,
		BundleJSON:       req.BundleJSON,
		DSSEEnvelopeJSON: req.DSSEEnvelopeJSON,
		CosignSignature:  req.CosignSignature,
		CosignPayload:    []byte(req.CosignPayload),
		PublicKeyPEM:     req.PublicKeyPEM,
		CertificatePEM:   req.CertificatePEM,
		TrustedRootPEM:   req.TrustedRootPEM,
		Now:              time.Now().UTC(),
	})
	if res.Status == attestation.StatusInvalid && len(res.SubjectDigest) != 71 {
		fail(c, http.StatusBadRequest, "invalid_subject_digest", "subject_digest must match sha256:<64 hex>")
		return
	}
	evMap := res.Evidence
	if evMap == nil {
		evMap = map[string]any{}
	}
	if len(res.Errors) > 0 {
		evMap["errors"] = res.Errors
	}
	evRaw, _ := json.Marshal(evMap)
	rec, err := s.Store.RecordAttestation(c.Request.Context(), store.ArtifactAttestation{
		OrgID:                 user.OrgID,
		ProjectID:             projectID,
		RegistryImageDigestID: regDigestID,
		SubjectType:           subjectType,
		SubjectRef:            subjectRef,
		SubjectDigest:         res.SubjectDigest,
		AttestationKind:       res.Kind,
		Status:                res.Status,
		PredicateType:         res.PredicateType,
		BuilderID:             res.BuilderID,
		SignerIdentity:        res.SignerIdentity,
		KeyFingerprint:        res.KeyFingerprint,
		BundleSHA256:          res.BundleSHA256,
		Evidence:              evRaw,
		VerifiedAt:            time.Now().UTC(),
		CreatedBy:             &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	action := "attestation.verified"
	if res.Status != attestation.StatusVerified {
		action = "attestation.failed"
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, action, rec.ID.String(), map[string]any{
		"project_id":       projectID.String(),
		"subject_digest":   rec.SubjectDigest,
		"attestation_kind": rec.AttestationKind,
		"status":           rec.Status,
	})
	c.JSON(http.StatusCreated, gin.H{"attestation": rec, "result": res})
}

func (s *Server) listProjectAttestations(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	rows, err := s.Store.ListProjectAttestations(c.Request.Context(), user.OrgID, projectID, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"attestations": rows})
}

func (s *Server) listOrgAttestations(c *gin.Context) {
	user, _ := currentUser(c)
	f := store.AttestationFilter{
		Status:        c.Query("status"),
		Kind:          c.Query("kind"),
		SubjectDigest: c.Query("subject_digest"),
		Limit:         50,
	}
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			f.Limit = n
		}
	}
	if raw := strings.TrimSpace(c.Query("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		f.ProjectID = &id
	}
	rows, err := s.Store.ListOrgAttestations(c.Request.Context(), user.OrgID, f)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"attestations": rows})
}
