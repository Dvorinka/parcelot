package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/pqc"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) getPQCStatus(c *gin.Context) {
	user, _ := currentUser(c)
	policy := egress.CryptoPolicy()
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.CryptoPolicy) != "" {
		policy = s.Cfg.CryptoPolicy
	}
	snap, err := s.Store.LatestCryptoSnapshot(c.Request.Context(), user.OrgID, nil)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}
	hasSnap := err == nil
	resp := gin.H{
		"crypto_policy":    policy,
		"envelope_schema":  pqc.EnvelopeSchema,
		"hybrid_kem":       "ML-KEM-768 (NIST FIPS 203)",
		"tls_hybrid_curve": "X25519MLKEM768",
		"has_snapshot":     hasSnap,
	}
	if hasSnap {
		resp["latest_snapshot"] = gin.H{
			"id":                      snap.ID,
			"target":                  snap.Target,
			"total_assets":            snap.TotalAssets,
			"quantum_safe":            snap.QuantumSafe,
			"grover_reduced":          snap.GroverReduced,
			"quantum_vulnerable_shor": snap.QuantumVulnerableShor,
			"weak_classical":          snap.WeakClassical,
			"created_at":              snap.CreatedAt,
		}
	}
	c.JSON(http.StatusOK, resp)
}

type pqcScanRequest struct {
	Target    string            `json:"target"`
	ProjectID string            `json:"project_id,omitempty"`
	Files     map[string]string `json:"files"`
}

func (s *Server) scanPQCCBOM(c *gin.Context) {
	user, _ := currentUser(c)
	var req pqcScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid CBOM scan payload")
		return
	}
	if len(req.Files) == 0 || len(req.Files) > 500 {
		fail(c, http.StatusBadRequest, "invalid_files", "files must contain 1..500 entries")
		return
	}
	var projID *uuid.UUID
	if raw := strings.TrimSpace(req.ProjectID); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		projID = &id
	}
	rawFiles := make(map[string][]byte, len(req.Files))
	for k, v := range req.Files {
		if len(v) > 2<<20 {
			fail(c, http.StatusBadRequest, "file_too_large", "each file must be <= 2 MiB")
			return
		}
		rawFiles[k] = []byte(v)
	}
	doc := pqc.ScanFiles(strings.TrimSpace(req.Target), rawFiles, time.Now().UTC())
	policy := egress.CryptoPolicy()
	if s.Cfg != nil && s.Cfg.CryptoPolicy != "" {
		policy = s.Cfg.CryptoPolicy
	}
	snap, err := s.Store.SaveCryptoSnapshot(c.Request.Context(), user.OrgID, projID, &user.ID, policy, doc)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "pqc.cbom.scan", snap.ID.String(), map[string]any{
		"total_assets": doc.Summary.TotalAssets,
		"weak":         doc.Summary.WeakClassical,
		"shor":         doc.Summary.QuantumVulnerableShor,
	})
	c.JSON(http.StatusCreated, gin.H{"snapshot_id": snap.ID, "cbom": doc, "plan": pqc.BuildMigrationPlan(doc)})
}

func (s *Server) getLatestPQCCBOM(c *gin.Context) {
	user, _ := currentUser(c)
	snap, err := s.Store.LatestCryptoSnapshot(c.Request.Context(), user.OrgID, nil)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusOK, gin.H{"snapshot": nil, "cbom": nil})
			return
		}
		s.internalError(c, err)
		return
	}
	if strings.EqualFold(strings.TrimSpace(c.Query("format")), "cyclonedx") {
		c.Data(http.StatusOK, "application/vnd.cyclonedx+json; charset=utf-8", snap.CycloneDXJSON)
		return
	}
	var doc pqc.CBOMDocument
	_ = json.Unmarshal(snap.CBOMJSON, &doc)
	c.JSON(http.StatusOK, gin.H{
		"snapshot_id":   snap.ID,
		"crypto_policy": snap.CryptoPolicy,
		"created_at":    snap.CreatedAt,
		"cbom":          doc,
	})
}

func (s *Server) evaluatePQCHNDL(c *gin.Context) {
	var in pqc.HNDLInput
	if err := c.ShouldBindJSON(&in); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid HNDL input")
		return
	}
	c.JSON(http.StatusOK, pqc.EvaluateHNDL(in))
}

func (s *Server) getPQCMigrationPlan(c *gin.Context) {
	user, _ := currentUser(c)
	snap, err := s.Store.LatestCryptoSnapshot(c.Request.Context(), user.OrgID, nil)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusOK, pqc.BuildMigrationPlan(pqc.CBOMDocument{Assets: []pqc.CryptoAsset{}}))
			return
		}
		s.internalError(c, err)
		return
	}
	var doc pqc.CBOMDocument
	_ = json.Unmarshal(snap.CBOMJSON, &doc)
	c.JSON(http.StatusOK, pqc.BuildMigrationPlan(doc))
}
