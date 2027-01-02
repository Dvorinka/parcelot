package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/aibom"
)

type scanAIBOMRequest struct {
	Target    string            `json:"target,omitempty"`
	ProjectID string            `json:"project_id,omitempty"`
	Files     map[string]string `json:"files"`
}

func (s *Server) scanAIBOM(c *gin.Context) {
	user, _ := currentUser(c)
	var req scanAIBOMRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid AI-BOM scan payload")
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
		rawFiles[k] = []byte(v)
	}
	report := aibom.ScanFiles(strings.TrimSpace(req.Target), rawFiles, time.Now().UTC())
	comps, findings, err := s.Store.SaveAIBOMReport(c.Request.Context(), user.OrgID, projID, report)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "aibom.scan", user.OrgID.String(), map[string]any{
		"component_count": len(comps),
		"finding_count":   len(findings),
	})
	c.JSON(http.StatusCreated, gin.H{
		"components": comps,
		"findings":   findings,
		"cyclonedx":  aibom.ToCycloneDX16(report),
	})
}

func (s *Server) listAIBOMComponents(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListAIBOMComponents(c.Request.Context(), user.OrgID, 200)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"components": rows})
}

func (s *Server) listAIBOMFindings(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListAIBOMFindings(c.Request.Context(), user.OrgID, 200)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"findings": rows})
}
