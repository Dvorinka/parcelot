package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/repoposture"
)

type scanCICDRequest struct {
	ProjectID string            `json:"project_id,omitempty"`
	Files     map[string]string `json:"files"`
}

func (s *Server) scanCICDWorkflows(c *gin.Context) {
	user, _ := currentUser(c)
	var req scanCICDRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid workflow scan payload")
		return
	}
	if len(req.Files) == 0 || len(req.Files) > 200 {
		fail(c, http.StatusBadRequest, "invalid_files", "files must contain 1..200 entries")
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
	findings := repoposture.ScanWorkflows(rawFiles)
	saved, err := s.Store.SaveCICDFindings(c.Request.Context(), user.OrgID, projID, findings)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "repo_posture.cicd.scan", user.OrgID.String(), map[string]any{
		"finding_count": len(saved),
	})
	c.JSON(http.StatusOK, gin.H{"findings": saved})
}

func (s *Server) listCICDFindings(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListCICDFindings(c.Request.Context(), user.OrgID, 200)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"findings": rows})
}

func (s *Server) listRepoPostureAudits(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListRepoPostureAudits(c.Request.Context(), user.OrgID, 50)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"audits": rows})
}

type auditRepoPostureRequest struct {
	ProjectID     string `json:"project_id,omitempty"`
	Repository    string `json:"repository"`
	DefaultBranch string `json:"default_branch,omitempty"`
	APIBaseURL    string `json:"api_base_url,omitempty"`
	Token         string `json:"token,omitempty"`
}

func (s *Server) auditRepoPosture(c *gin.Context) {
	user, _ := currentUser(c)
	var req auditRepoPostureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid audit payload")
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
	baseURL := strings.TrimSpace(req.APIBaseURL)
	if baseURL == "" && s.Cfg != nil {
		baseURL = s.Cfg.GitHubAPIURL
	}
	report, err := repoposture.AuditGitHubRepo(c.Request.Context(), baseURL, req.Repository, req.DefaultBranch, req.Token, nil)
	if err != nil {
		fail(c, http.StatusBadGateway, "audit_failed", err.Error())
		return
	}
	saved, err := s.Store.SaveRepoPostureAudit(c.Request.Context(), user.OrgID, projID, &user.ID, report)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "repo_posture.audit", saved.ID.String(), map[string]any{
		"repository": saved.Repository,
		"score":      saved.Score,
	})
	c.JSON(http.StatusCreated, gin.H{"audit": saved, "report": report})
}
