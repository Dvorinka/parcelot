package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/upgradeconfidence"
)

func (s *Server) getStagedCampaign(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "campaign id must be a uuid")
		return
	}
	detail, err := s.Store.GetStagedCampaign(c.Request.Context(), user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "campaign not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"campaign": detail})
}

func (s *Server) advanceStagedCampaign(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "campaign id must be a uuid")
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&req)
	detail, err := s.Store.AdvanceStagedCampaign(c.Request.Context(), user.OrgID, id, &user.ID, strings.TrimSpace(req.Note))
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "campaign not found")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		fail(c, http.StatusConflict, "invalid_stage_transition", err.Error())
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "campaign.advance", id.String(), map[string]any{"stage": detail.RolloutStage})
	c.JSON(http.StatusOK, gin.H{"campaign": detail})
}

func (s *Server) verifyStagedCampaign(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "campaign id must be a uuid")
		return
	}
	var req struct {
		Passed   bool           `json:"passed"`
		Note     string         `json:"note"`
		Evidence map[string]any `json:"evidence"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid verification payload")
		return
	}
	detail, retired, err := s.Store.VerifyStagedCampaign(c.Request.Context(), user.OrgID, id, &user.ID, req.Passed, strings.TrimSpace(req.Note), req.Evidence)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "campaign not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "campaign.verify", id.String(), map[string]any{
		"passed": req.Passed, "stage": detail.RolloutStage, "mitigations_retired": retired,
	})
	c.JSON(http.StatusOK, gin.H{"campaign": detail, "mitigations_retired": retired})
}

func (s *Server) rollbackStagedCampaign(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "campaign id must be a uuid")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&req)
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "operator rollback"
	}
	detail, err := s.Store.RollbackStagedCampaign(c.Request.Context(), user.OrgID, id, &user.ID, reason)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "campaign not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "campaign.rollback", id.String(), map[string]any{"reason": reason})
	c.JSON(http.StatusOK, gin.H{"campaign": detail})
}

func (s *Server) linkMitigationToCampaign(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "campaign id must be a uuid")
		return
	}
	var req struct {
		MitigationRuleID string `json:"mitigation_rule_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid link payload")
		return
	}
	ruleID, err := uuid.Parse(strings.TrimSpace(req.MitigationRuleID))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_rule_id", "mitigation_rule_id must be a uuid")
		return
	}
	detail, err := s.Store.LinkMitigationToCampaign(c.Request.Context(), user.OrgID, id, ruleID, &user.ID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "campaign or mitigation rule not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "campaign.link_mitigation", id.String(), map[string]any{"mitigation_rule_id": ruleID.String()})
	c.JSON(http.StatusOK, gin.H{"campaign": detail})
}

func (s *Server) analyzeReleaseNotesHandler(c *gin.Context) {
	var req struct {
		FromVersion string `json:"from_version"`
		ToVersion   string `json:"to_version"`
		Notes       string `json:"notes"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid release notes payload")
		return
	}
	ev := upgradeconfidence.AnalyzeReleaseNotes(req.FromVersion, req.ToVersion, req.Notes)
	c.JSON(http.StatusOK, gin.H{"evidence": ev})
}

func (s *Server) evaluateAutoMergeHandler(c *gin.Context) {
	var req struct {
		Policy    remediation.AutoMergePolicy    `json:"policy"`
		Candidate remediation.AutoMergeCandidate `json:"candidate"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid auto-merge evaluation payload")
		return
	}
	dec := remediation.EvaluateAutoMerge(req.Policy, req.Candidate)
	c.JSON(http.StatusOK, gin.H{"decision": dec})
}

func (s *Server) remediationEffectivenessReport(c *gin.Context) {
	user, _ := currentUser(c)
	rep, err := s.Store.RemediationEffectiveness(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	writeJSONETag(c, gin.H{"report": rep})
}
