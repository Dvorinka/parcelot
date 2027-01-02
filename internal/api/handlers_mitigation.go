package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/mitigation"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) listMitigationRules(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	filter := store.MitigationRuleFilter{ProjectID: projectID, Status: strings.ToLower(strings.TrimSpace(c.Query("status")))}
	switch c.DefaultQuery("status", "") {
	case "", "draft", "active", "expired", "revoked":
	default:
		fail(c, http.StatusBadRequest, "invalid_status", "status must be draft, active, expired, or revoked")
		return
	}
	rules, err := s.Store.ListMitigationRules(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	writeJSONETag(c, gin.H{"mitigation_rules": rules})
}

func (s *Server) getMitigationRule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "mitigation rule id must be a uuid")
		return
	}
	rule, err := s.Store.GetMitigationRule(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "mitigation rule not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if rule.ProjectID != nil && !s.ensureProjectPermission(c, user, *rule.ProjectID, "read") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"mitigation_rule": rule})
}

func (s *Server) createMitigationRule(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		fail(c, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MiB or could not be read")
		return
	}
	var spec mitigation.Spec
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be a valid mitigation rule specification")
		return
	}
	generated, err := mitigation.Generate(spec, time.Now().UTC())
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_mitigation_spec", err.Error())
		return
	}
	stored, err := s.Store.CreateMitigationRule(c.Request.Context(), store.MitigationRule{
		OrgID:              user.OrgID,
		ProjectID:          &projectID,
		RuleID:             generated.RuleID,
		RuleName:           generated.RuleName,
		VulnerabilityID:    generated.VulnerabilityID,
		PackageName:        generated.PackageName,
		Ecosystem:          generated.Ecosystem,
		InstalledVersion:   generated.InstalledVersion,
		FixedVersion:       generated.FixedVersion,
		AffectedRange:      generated.AffectedRange,
		Engine:             generated.Engine,
		Mode:               generated.Mode,
		LogOnly:            generated.LogOnly,
		Target:             generated.Target,
		Pattern:            generated.Pattern,
		SecLang:            generated.SecLang,
		IngressAnnotations: generated.IngressAnnotations,
		VersionEvidence:    generated.VersionEvidence,
		Status:             "draft",
		ExpiresAt:          generated.ExpiresAt,
		RequestedBy:        &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "mitigation.rule_create", stored.ID.String(), map[string]any{
		"vulnerability_id": stored.VulnerabilityID, "package_name": stored.PackageName,
		"mode": stored.Mode, "log_only": stored.LogOnly, "status": stored.Status,
	})
	c.JSON(http.StatusCreated, gin.H{"mitigation_rule": stored})
}

func (s *Server) approveMitigationRule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "mitigation rule id must be a uuid")
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	if c.Request.ContentLength != 0 {
		body, readErr := io.ReadAll(io.LimitReader(c.Request.Body, (64<<10)+1))
		if readErr != nil || len(body) > 64<<10 {
			fail(c, http.StatusBadRequest, "invalid_body", "request body exceeds 64 KiB")
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with an optional note")
				return
			}
		}
	}
	rule, err := s.Store.ApproveMitigationRule(c.Request.Context(), user.OrgID, id, user.ID, req.Note, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "mitigation rule not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "mitigation_rule_conflict", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "mitigation.rule_approve", rule.ID.String(), map[string]any{
		"mode": rule.Mode, "log_only": rule.LogOnly,
	})
	c.JSON(http.StatusOK, gin.H{"mitigation_rule": rule})
}

func (s *Server) revokeMitigationRule(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "mitigation rule id must be a uuid")
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	if c.Request.ContentLength != 0 {
		body, readErr := io.ReadAll(io.LimitReader(c.Request.Body, (64<<10)+1))
		if readErr != nil || len(body) > 64<<10 {
			fail(c, http.StatusBadRequest, "invalid_body", "request body exceeds 64 KiB")
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				fail(c, http.StatusBadRequest, "invalid_json", "request body must be JSON with an optional note")
				return
			}
		}
	}
	rule, err := s.Store.RevokeMitigationRule(c.Request.Context(), user.OrgID, id, user.ID, req.Note, time.Now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "mitigation rule not found")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			fail(c, http.StatusConflict, "mitigation_rule_conflict", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "mitigation.rule_revoke", rule.ID.String())
	c.JSON(http.StatusOK, gin.H{"mitigation_rule": rule})
}
