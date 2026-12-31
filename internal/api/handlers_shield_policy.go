package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/deps"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/shieldpolicy"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) getShieldPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	rec, err := s.Store.ShieldPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": rec})
}

func (s *Server) putShieldPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, (64<<10)+1))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "shield policy body could not be read")
		return
	}
	if len(raw) > 64<<10 {
		fail(c, http.StatusRequestEntityTooLarge, "policy_too_large", "shield policy exceeds 64 KiB")
		return
	}
	policy, err := shieldpolicy.Parse(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_shield_policy", err.Error())
		return
	}
	rec, err := s.Store.UpsertShieldPolicy(c.Request.Context(), user.OrgID, policy, &user.ID)
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_shield_policy", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "shield.policy.updated", user.OrgID.String(), map[string]any{
		"revision": rec.Revision, "allow": len(policy.Allow), "block": len(policy.Block),
		"warn": len(policy.Warn), "signal_policy_count": len(policy.SignalPolicy),
		"profiles": len(policy.Profiles), "fail_open": policy.FailOpen,
	})
	c.JSON(http.StatusOK, gin.H{"policy": rec})
}

func (s *Server) listShieldExceptions(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	rows, err := s.Store.ShieldExceptions(c.Request.Context(), user.OrgID, c.Query("status"), projectID, limit)
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_filter", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"exceptions": rows})
}

func (s *Server) getShieldException(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "shield exception id must be a uuid")
		return
	}
	ex, err := s.Store.ShieldExceptionByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "shield exception not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if ex.ProjectID != nil && !s.ensureProjectPermission(c, user, *ex.ProjectID, "read") {
		return
	}
	c.JSON(http.StatusOK, gin.H{"exception": ex})
}

type createShieldExceptionBody struct {
	ProjectID   *uuid.UUID `json:"project_id"`
	Ecosystem   string     `json:"ecosystem"`
	PackageName string     `json:"package_name"`
	Version     string     `json:"version"`
	Environment string     `json:"environment"`
	SignalID    string     `json:"signal_id"`
	Effect      string     `json:"effect"`
	Reason      string     `json:"reason"`
	ExpiresAt   time.Time  `json:"expires_at"`
}

func (s *Server) createShieldException(c *gin.Context) {
	user, _ := currentUser(c)
	var body createShieldExceptionBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "shield exception body must be valid json")
		return
	}
	if body.ProjectID != nil {
		project, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, *body.ProjectID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "project not found")
				return
			}
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, project.ID, "maintain") {
			return
		}
	}
	if signalID := strings.TrimSpace(body.SignalID); signalID != "" {
		if _, ok := risk.LookupDefinition(signalID); !ok {
			fail(c, http.StatusBadRequest, "invalid_shield_exception", "signal_id must be a registered package risk signal")
			return
		}
	}
	created, err := s.Store.CreateShieldException(c.Request.Context(), store.ShieldException{
		OrgID: user.OrgID, ProjectID: body.ProjectID, Ecosystem: body.Ecosystem,
		PackageName: body.PackageName, Version: body.Version, Environment: body.Environment,
		SignalID: body.SignalID, Effect: body.Effect, Reason: body.Reason,
		RequestedBy: user.ID, ExpiresAt: body.ExpiresAt,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_shield_exception", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "shield.exception.created", created.ID.String(), map[string]any{
		"ecosystem": created.Ecosystem, "package_name": created.PackageName, "version": created.Version,
		"environment": created.Environment, "signal_id": created.SignalID, "effect": created.Effect,
		"expires_at": created.ExpiresAt.UTC().Format(time.RFC3339Nano), "status": "pending",
	})
	c.JSON(http.StatusCreated, gin.H{"exception": created})
}

type shieldExceptionNoteBody struct {
	DecisionNote string `json:"decision_note"`
}

func (s *Server) approveShieldException(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "shield exception id must be a uuid")
		return
	}
	var body shieldExceptionNoteBody
	if err := c.ShouldBindJSON(&body); err != nil && c.Request.ContentLength != 0 {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	updated, err := s.Store.ApproveShieldException(c.Request.Context(), user.OrgID, id, user.ID, body.DecisionNote)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			fail(c, http.StatusNotFound, "not_found", "shield exception not found")
		case errors.Is(err, store.ErrConflict):
			fail(c, http.StatusConflict, "shield_exception_conflict", err.Error())
		case errors.Is(err, store.ErrInvalid):
			fail(c, http.StatusBadRequest, "invalid_shield_exception", err.Error())
		default:
			s.internalError(c, err)
		}
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "shield.exception.approved", updated.ID.String(), map[string]any{
		"requested_by": updated.RequestedBy.String(), "approved_by": user.ID.String(),
		"package_name": updated.PackageName, "ecosystem": updated.Ecosystem, "effect": updated.Effect,
		"expires_at": updated.ExpiresAt.UTC().Format(time.RFC3339Nano),
	})
	c.JSON(http.StatusOK, gin.H{"exception": updated})
}

func (s *Server) rejectOrRevokeShieldException(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, _ := currentUser(c)
		id, err := uuid.Parse(c.Param("id"))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "shield exception id must be a uuid")
			return
		}
		var body shieldExceptionNoteBody
		if err := c.ShouldBindJSON(&body); err != nil && c.Request.ContentLength != 0 {
			fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
			return
		}
		updated, err := s.Store.DecideShieldException(c.Request.Context(), user.OrgID, id, user.ID, action, body.DecisionNote)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrNotFound):
				fail(c, http.StatusNotFound, "not_found", "shield exception not found")
			case errors.Is(err, store.ErrConflict):
				fail(c, http.StatusConflict, "shield_exception_conflict", err.Error())
			case errors.Is(err, store.ErrInvalid):
				fail(c, http.StatusBadRequest, "invalid_shield_exception", err.Error())
			default:
				s.internalError(c, err)
			}
			return
		}
		s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "shield.exception."+updated.Status, updated.ID.String(), map[string]any{
			"package_name": updated.PackageName, "ecosystem": updated.Ecosystem, "status": updated.Status,
		})
		c.JSON(http.StatusOK, gin.H{"exception": updated})
	}
}

type evaluateShieldBody struct {
	ProjectID   *uuid.UUID `json:"project_id"`
	Ecosystem   string     `json:"ecosystem"`
	PackageName string     `json:"package_name"`
	Version     string     `json:"version"`
	Environment string     `json:"environment"`
	Record      *bool      `json:"record"`
}

// evaluateShieldPolicy computes the effective org policy verdict for one
// package from stored org policy, active dual-control exceptions, environment
// profile and stored package risk signals, and records a shield.decision audit
// event (which existing audit export and SIEM streaming deliver).
func (s *Server) evaluateShieldPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	var body evaluateShieldBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "evaluation body must be valid json")
		return
	}
	ecosystem := strings.ToLower(strings.TrimSpace(body.Ecosystem))
	name := strings.TrimSpace(body.PackageName)
	version := strings.TrimSpace(body.Version)
	if ecosystem == "" || name == "" || len(name) > 214 || len(version) > 128 {
		fail(c, http.StatusBadRequest, "invalid_package", "ecosystem and package_name are required within bounds")
		return
	}
	if _, err := shieldpolicy.NormalizeEnvironment(body.Environment); err != nil {
		fail(c, http.StatusBadRequest, "invalid_environment", err.Error())
		return
	}
	purl, err := deps.MakePURL(ecosystem, "", name, version)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_package", "package identity cannot be normalized: "+err.Error())
		return
	}
	if body.ProjectID != nil {
		project, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, *body.ProjectID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "project not found")
				return
			}
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, project.ID, "read") {
			return
		}
	}
	policyRec, err := s.Store.ShieldPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	storedExceptions, err := s.Store.ShieldExceptions(c.Request.Context(), user.OrgID, "active", body.ProjectID, 200)
	if err != nil {
		s.internalError(c, err)
		return
	}
	exceptions := make([]shieldpolicy.Exception, 0, len(storedExceptions))
	for _, ex := range storedExceptions {
		if ex.ProjectID != nil && (body.ProjectID == nil || *body.ProjectID != *ex.ProjectID) {
			continue
		}
		if ex.ApprovedBy == nil {
			continue
		}
		exceptions = append(exceptions, shieldpolicy.Exception{
			ID: ex.ID.String(), ProjectID: uuidStringPtr(ex.ProjectID), Ecosystem: ex.Ecosystem,
			PackageName: ex.PackageName, Version: ex.Version, Environment: ex.Environment,
			SignalID: ex.SignalID, Effect: ex.Effect, Status: ex.Status,
			RequestedBy: ex.RequestedBy.String(), ApprovedBy: ex.ApprovedBy.String(),
			ExpiresAt: ex.ExpiresAt, Reason: ex.Reason,
		})
	}
	riskSignals, _, err := s.Store.ListRiskSignals(c.Request.Context(), user.OrgID, store.RiskSignalFilter{
		SubjectType: risk.SubjectTypePackage, SubjectKey: purl, Limit: 200,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	signals := make([]shieldpolicy.Signal, 0, len(riskSignals))
	for _, signal := range riskSignals {
		signals = append(signals, shieldpolicy.Signal{ID: signal.SignalID, Severity: signal.Severity, Explanation: signal.Explanation})
	}
	decision, err := shieldpolicy.Evaluate(policyRec.Policy, body.Environment,
		shieldpolicy.Package{Ecosystem: ecosystem, Name: name, Version: version, PURL: purl}, signals, exceptions, time.Now().UTC())
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_evaluation", err.Error())
		return
	}
	record := body.Record == nil || *body.Record
	if record {
		meta := map[string]any{
			"decision": decision.Decision, "reason": decision.Reason, "signals": decision.Signals,
			"environment": decision.Environment, "exception_id": decision.ExceptionID,
			"policy_revision": policyRec.Revision, "source": decision.Source, "fail_open": decision.FailOpen,
			"ecosystem": ecosystem, "package_name": name, "package_version": version,
			"manager": "api", "offline": false,
		}
		if body.ProjectID != nil {
			meta["project_id"] = body.ProjectID.String()
		}
		s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "shield.decision", purl, meta)
	}
	c.JSON(http.StatusOK, gin.H{"decision": decision, "policy_revision": policyRec.Revision, "purl": purl, "recorded": record})
}

func uuidStringPtr(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}
