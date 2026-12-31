package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/store"
)

type createRiskSignalInput struct {
	SignalID      string              `json:"signal_id"`
	SignalVersion string              `json:"signal_version"`
	SubjectType   string              `json:"subject_type"`
	SubjectKey    string              `json:"subject_key"`
	Severity      string              `json:"severity"`
	Confidence    string              `json:"confidence"`
	Title         string              `json:"title"`
	Explanation   string              `json:"explanation"`
	License       string              `json:"license"`
	Detail        map[string]any      `json:"detail"`
	Evidence      []risk.EvidenceLink `json:"evidence"`
	ObservedAt    *time.Time          `json:"observed_at"`
	ExpiresAt     *time.Time          `json:"expires_at"`
}

func (s *Server) listRiskSignals(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 100, 200)
	if !ok {
		return
	}
	rows, total, err := s.Store.ListRiskSignals(c.Request.Context(), user.OrgID, store.RiskSignalFilter{
		SubjectType: c.Query("subject_type"),
		SubjectKey:  c.Query("subject_key"),
		SignalID:    c.Query("signal_id"),
		Limit:       limit,
		Offset:      offset,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_filter", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"signals": rows, "page": gin.H{"limit": limit, "offset": offset, "total": total}})
}

// createRiskSignal upserts one explainable signal and its evidence links.
// Signals are org-scoped risk metadata, so admin role and write scope apply.
func (s *Server) createRiskSignal(c *gin.Context) {
	user, _ := currentUser(c)
	var input createRiskSignalInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "risk signal body must be valid json")
		return
	}
	sig := risk.Signal{
		SignalID:      input.SignalID,
		SignalVersion: input.SignalVersion,
		SubjectType:   input.SubjectType,
		SubjectKey:    input.SubjectKey,
		Severity:      input.Severity,
		Confidence:    input.Confidence,
		Title:         input.Title,
		Explanation:   input.Explanation,
		License:       input.License,
		Detail:        input.Detail,
		Evidence:      input.Evidence,
		ExpiresAt:     input.ExpiresAt,
	}
	if input.ObservedAt != nil {
		sig.ObservedAt = *input.ObservedAt
	}
	stored, err := s.Store.UpsertRiskSignal(c.Request.Context(), user.OrgID, sig)
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			fail(c, http.StatusBadRequest, "invalid_signal", err.Error())
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "risk_signal.upserted",
		stored.SignalID+"@"+stored.SignalVersion+":"+stored.SubjectType+":"+stored.SubjectKey)
	c.JSON(http.StatusOK, gin.H{"signal": stored})
}

// riskSignalMetadataLegend returns the static vocabulary used by explainable
// finding metadata and risk signals. It exists so clients can describe fields
// without hardcoding enums.
func (s *Server) riskSignalMetadataLegend(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"subject_types": []string{
			risk.SubjectTypePackage, risk.SubjectTypeFinding, risk.SubjectTypeProject,
			risk.SubjectTypeArtifact, risk.SubjectTypeAsset,
		},
		"confidence": []string{
			risk.ConfidenceUnknown, risk.ConfidenceLow, risk.ConfidenceMedium,
			risk.ConfidenceHigh, risk.ConfidenceConfirmed,
		},
		"evidence_types": []string{
			risk.EvidenceFinding, risk.EvidenceScanRun, risk.EvidenceArtifact,
			risk.EvidenceAdvisory, risk.EvidencePackage, risk.EvidenceProject,
			risk.EvidenceURL, risk.EvidenceDocument,
		},
		"finding_kinds": []string{
			risk.FindingKindDependencyVulnerability, risk.FindingKindArtifactMalware,
			risk.FindingKindThreatIndicator, risk.FindingKindSAST, risk.FindingKindSecret,
			risk.FindingKindMisconfiguration, risk.FindingKindIaC, risk.FindingKindLicense,
			risk.FindingKindPackageRisk, risk.FindingKindAIComponent,
		},
		"reachability_tiers": []string{
			risk.ReachabilityTierDependency, risk.ReachabilityTierSymbol,
			risk.ReachabilityTierRuntime, risk.ReachabilityTierUnknown,
		},
		"defaults": gin.H{
			"finding_kind":      risk.FindingKindDependencyVulnerability,
			"reachability_tier": risk.ReachabilityTierDependency,
			"signal_version":    risk.DefaultSignalVersion,
		},
	})
}
