package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/secfinding"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) getSecurityTaxonomy(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"categories":            secfinding.AllCategories(),
		"actions":               secfinding.AllActions(),
		"untrusted_data_notice": secfinding.UntrustedDataNotice,
	})
}

func (s *Server) listSecurityPolicyRules(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListSecurityPolicyRules(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rules": rows})
}

type upsertSecurityPolicyRuleRequest struct {
	Category    string `json:"category"`
	Environment string `json:"environment"`
	MinSeverity string `json:"min_severity"`
	Action      string `json:"action"`
	Enabled     *bool  `json:"enabled"`
}

func (s *Server) upsertSecurityPolicyRule(c *gin.Context) {
	user, _ := currentUser(c)
	var req upsertSecurityPolicyRuleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid security policy rule payload")
		return
	}
	cat := strings.ToLower(strings.TrimSpace(req.Category))
	if cat != "*" && cat != "all" && !secfinding.ValidCategory(cat) {
		fail(c, http.StatusBadRequest, "invalid_category", "unsupported finding category")
		return
	}
	env := strings.ToLower(strings.TrimSpace(req.Environment))
	if env == "" {
		env = "all"
	}
	switch env {
	case "all", "dev", "ci", "staging", "production":
	default:
		fail(c, http.StatusBadRequest, "invalid_environment", "environment must be all, dev, ci, staging, or production")
		return
	}
	sev := strings.ToUpper(strings.TrimSpace(req.MinSeverity))
	if sev == "" {
		sev = "HIGH"
	}
	switch sev {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN":
	default:
		fail(c, http.StatusBadRequest, "invalid_severity", "min_severity must be CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if !secfinding.ValidAction(action) {
		fail(c, http.StatusBadRequest, "invalid_action", "unsupported policy action")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rec, err := s.Store.UpsertSecurityPolicyRule(c.Request.Context(), user.OrgID, secfinding.PolicyRule{
		Category: cat, Environment: env, MinSeverity: sev, Action: action, Enabled: enabled,
	}, &user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "security.policy_rule.upsert", rec.ID.String(), map[string]any{
		"category": rec.Category, "environment": rec.Environment, "min_severity": rec.MinSeverity, "action": rec.Action, "enabled": rec.Enabled,
	})
	c.JSON(http.StatusOK, gin.H{"rule": rec})
}

func (s *Server) deleteSecurityPolicyRule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "rule id must be a uuid")
		return
	}
	if err := s.Store.DeleteSecurityPolicyRule(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "security policy rule not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "security.policy_rule.delete", id.String())
	c.Status(http.StatusNoContent)
}

type evaluateSecurityPolicyRequest struct {
	Environment string                         `json:"environment"`
	Findings    []secfinding.NormalizedFinding `json:"findings"`
}

func (s *Server) evaluateSecurityPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	var req evaluateSecurityPolicyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid evaluation payload")
		return
	}
	if len(req.Findings) > 500 {
		fail(c, http.StatusBadRequest, "too_many_findings", "at most 500 findings can be evaluated at once")
		return
	}
	rows, err := s.Store.ListSecurityPolicyRules(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rules := make([]secfinding.PolicyRule, 0, len(rows))
	for _, r := range rows {
		rules = append(rules, secfinding.PolicyRule{
			ID: r.ID.String(), Category: r.Category, Environment: r.Environment,
			MinSeverity: r.MinSeverity, Action: r.Action, Enabled: r.Enabled,
		})
	}
	eval := secfinding.EvaluateRules(rules, req.Findings, req.Environment)
	c.JSON(http.StatusOK, eval)
}

func (s *Server) listFindingQuarantines(c *gin.Context) {
	user, _ := currentUser(c)
	var projectID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		projectID = &id
	}
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	rows, err := s.Store.ListFindingQuarantines(c.Request.Context(), user.OrgID, projectID, c.Query("status"), limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"quarantines": rows})
}

type createQuarantineRequest struct {
	ProjectID      string `json:"project_id"`
	FindingRefType string `json:"finding_ref_type"`
	FindingRefID   string `json:"finding_ref_id"`
	Category       string `json:"category"`
	Subject        string `json:"subject"`
	Reason         string `json:"reason"`
}

func (s *Server) createFindingQuarantine(c *gin.Context) {
	user, _ := currentUser(c)
	var req createQuarantineRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid quarantine payload")
		return
	}
	projectID, err := uuid.Parse(strings.TrimSpace(req.ProjectID))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
		return
	}
	refType := strings.ToLower(strings.TrimSpace(req.FindingRefType))
	switch refType {
	case "scan_finding", "ingested_finding", "malware_finding", "threat_indicator", "attack_surface":
	default:
		fail(c, http.StatusBadRequest, "invalid_ref_type", "unsupported finding_ref_type")
		return
	}
	refID := strings.TrimSpace(req.FindingRefID)
	if refID == "" || len(refID) > 256 {
		fail(c, http.StatusBadRequest, "invalid_ref_id", "finding_ref_id is required")
		return
	}
	cat := strings.ToLower(strings.TrimSpace(req.Category))
	if !secfinding.ValidCategory(cat) {
		fail(c, http.StatusBadRequest, "invalid_category", "unsupported finding category")
		return
	}
	rec, err := s.Store.CreateFindingQuarantine(c.Request.Context(), store.FindingQuarantineRecord{
		OrgID: user.OrgID, ProjectID: projectID, FindingRefType: refType, FindingRefID: refID,
		Category: cat, Subject: req.Subject, Reason: req.Reason, QuarantinedBy: &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "security.quarantine.flag", rec.ID.String(), map[string]any{
		"project_id": projectID.String(), "finding_ref_type": refType, "finding_ref_id": refID,
		"category": cat, "subject": rec.Subject, "reason": rec.Reason,
	})
	c.JSON(http.StatusCreated, gin.H{"quarantine": rec})
}

type releaseQuarantineRequest struct {
	ReleaseReason string `json:"release_reason"`
}

func (s *Server) releaseFindingQuarantine(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "quarantine id must be a uuid")
		return
	}
	var req releaseQuarantineRequest
	_ = c.ShouldBindJSON(&req)
	rec, err := s.Store.ReleaseFindingQuarantine(c.Request.Context(), user.OrgID, id, &user.ID, req.ReleaseReason)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "active quarantine not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "security.quarantine.release", rec.ID.String(), map[string]any{
		"project_id": rec.ProjectID.String(), "release_reason": rec.ReleaseReason,
	})
	c.JSON(http.StatusOK, gin.H{"quarantine": rec})
}
