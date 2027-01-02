package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/pqc"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) runPQCTLSProbe(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Host) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "host is required")
		return
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 443
	}
	res, err := pqc.ProbeTLS(c.Request.Context(), req.Host, req.Port)
	if err != nil {
		// Offline/egress refusal fails closed with 403 and does not leak internal details.
		fail(c, http.StatusForbidden, "probe_blocked", err.Error())
		return
	}
	rec, saveErr := s.Store.SavePQCLiveProbe(c.Request.Context(), user.OrgID, res)
	if saveErr != nil {
		s.internalError(c, saveErr)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "pqc.tls_probed", rec.Host, map[string]any{"port": rec.Port, "hybrid_pqc": rec.HybridPQC, "curve": rec.CurveName})
	c.JSON(http.StatusOK, gin.H{"probe": rec})
}

func (s *Server) listPQCTLSProbes(c *gin.Context) {
	user, _ := currentUser(c)
	probes, err := s.Store.ListPQCLiveProbes(c.Request.Context(), user.OrgID, parseBoundedLimit(c.Query("limit"), 50, 1, 200))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"probes": probes})
}

func (s *Server) getPQCComplianceProfiles(c *gin.Context) {
	user, _ := currentUser(c)
	snap, err := s.Store.LatestCryptoSnapshot(c.Request.Context(), user.OrgID, nil)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(c, err)
		return
	}
	var doc pqc.CBOMDocument
	if err == nil {
		_ = json.Unmarshal(snap.CBOMJSON, &doc)
	}
	c.JSON(http.StatusOK, pqc.EvaluateComplianceProfiles(doc))
}

func (s *Server) getPQCWatch(c *gin.Context) {
	user, _ := currentUser(c)
	items, err := s.Store.ListPQCWatchItems(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) upsertPQCWatch(c *gin.Context) {
	user, _ := currentUser(c)
	var item pqc.StandardWatchItem
	if err := c.ShouldBindJSON(&item); err != nil || strings.TrimSpace(item.StandardID) == "" || strings.TrimSpace(item.Title) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "standard_id and title are required")
		return
	}
	item.StandardID = strings.TrimSpace(item.StandardID)
	item.Title = strings.TrimSpace(item.Title)
	saved, err := s.Store.UpsertPQCWatchItem(c.Request.Context(), user.OrgID, item)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "pqc.watch_upserted", saved.StandardID, map[string]any{"status": saved.Status})
	c.JSON(http.StatusOK, gin.H{"item": saved})
}

func (s *Server) getPQCCustody(c *gin.Context) {
	custody := pqc.NewLocalSealedCustody(s.Cipher)
	c.JSON(http.StatusOK, gin.H{"custody": custody.Health(c.Request.Context())})
}
