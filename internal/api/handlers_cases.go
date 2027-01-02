package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) listSecurityCases(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListSecurityCases(c.Request.Context(), user.OrgID, parseBoundedLimit(c.Query("limit"), 50, 1, 200))
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"cases": rows})
}

func (s *Server) createSecurityCase(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ProjectID   string   `json:"project_id,omitempty"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Severity    string   `json:"severity"`
		SLAHours    int      `json:"sla_hours"`
		FindingRefs []string `json:"finding_refs"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid case payload")
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" || len(title) > 160 {
		fail(c, http.StatusBadRequest, "invalid_title", "title must be 1..160 characters")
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
	var due *time.Time
	if req.SLAHours > 0 {
		t := time.Now().UTC().Add(time.Duration(req.SLAHours) * time.Hour)
		due = &t
	}
	sev := strings.ToUpper(strings.TrimSpace(req.Severity))
	if sev == "" {
		sev = "MEDIUM"
	}
	refs, _ := json.Marshal(req.FindingRefs)
	if string(refs) == "null" {
		refs = []byte("[]")
	}
	sc, err := s.Store.CreateSecurityCase(c.Request.Context(), store.SecurityCase{
		OrgID: user.OrgID, ProjectID: projID, Title: title, Description: strings.TrimSpace(req.Description),
		Severity: sev, SLADueAt: due, FindingRefs: refs, CreatedBy: &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "case.created", sc.ID.String(), map[string]any{"severity": sc.Severity, "title": sc.Title})
	c.JSON(http.StatusCreated, gin.H{"case": sc})
}

func (s *Server) getSecurityCase(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "case id must be a uuid")
		return
	}
	sc, comments, err := s.Store.GetSecurityCase(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "case not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"case": sc, "comments": comments})
}

func (s *Server) updateSecurityCase(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "case id must be a uuid")
		return
	}
	var req struct {
		Status          string `json:"status"`
		ExternalTracker string `json:"external_tracker"`
		ExternalRef     string `json:"external_ref"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid update payload")
		return
	}
	st := strings.ToLower(strings.TrimSpace(req.Status))
	if st != "" {
		switch st {
		case "open", "in_progress", "mitigated", "resolved", "closed":
		default:
			fail(c, http.StatusBadRequest, "invalid_status", "unsupported case status")
			return
		}
	}
	sc, err := s.Store.UpdateSecurityCaseStatus(c.Request.Context(), user.OrgID, id, st, strings.TrimSpace(req.ExternalTracker), strings.TrimSpace(req.ExternalRef))
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "case not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "case.updated", sc.ID.String(), map[string]any{"status": sc.Status})
	c.JSON(http.StatusOK, gin.H{"case": sc})
}

func (s *Server) addSecurityCaseComment(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "case id must be a uuid")
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.Body) == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "comment body is required")
		return
	}
	cm, err := s.Store.AddSecurityCaseComment(c.Request.Context(), user.OrgID, id, &user.ID, strings.TrimSpace(req.Body), "comment")
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "case not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"comment": cm})
}

func (s *Server) buildCaseTicketPayload(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "case id must be a uuid")
		return
	}
	var req struct {
		Tracker string `json:"tracker"` // jira | linear | github | servicenow
	}
	_ = c.ShouldBindJSON(&req)
	tracker := strings.ToLower(strings.TrimSpace(req.Tracker))
	if tracker == "" {
		tracker = "linear"
	}
	sc, _, err := s.Store.GetSecurityCase(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "case not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	var payload map[string]any
	switch tracker {
	case "jira":
		payload = map[string]any{"fields": map[string]any{"summary": sc.Title, "description": sc.Description, "priority": map[string]string{"name": sc.Severity}}}
	case "servicenow":
		payload = map[string]any{"short_description": sc.Title, "description": sc.Description, "severity": sc.Severity}
	case "github":
		payload = map[string]any{"title": sc.Title, "body": sc.Description, "labels": []string{"security", strings.ToLower(sc.Severity)}}
	default:
		tracker = "linear"
		payload = map[string]any{"title": sc.Title, "description": sc.Description, "priorityLabel": sc.Severity}
	}
	c.JSON(http.StatusOK, gin.H{"tracker": tracker, "payload": payload})
}
