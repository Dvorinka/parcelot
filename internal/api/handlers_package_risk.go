package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) listRiskSignalRegistry(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"signals": risk.Registry()})
}

// getPackageRisk returns the explainable package risk page for one PURL:
// stored org-scoped signals enriched with registry docs, complete registry
// definitions, and registry IDs not yet recorded for the package.
func (s *Server) getPackageRisk(c *gin.Context) {
	user, _ := currentUser(c)
	subjectKey := strings.TrimSpace(c.Query("subject_key"))
	if subjectKey == "" {
		subjectKey = strings.TrimSpace(c.Query("purl"))
	}
	if subjectKey == "" || len(subjectKey) > 512 || strings.ContainsRune(subjectKey, 0) {
		fail(c, http.StatusBadRequest, "invalid_subject_key", "subject_key (package PURL) is required and must be at most 512 characters")
		return
	}
	rows, total, err := s.Store.ListRiskSignals(c.Request.Context(), user.OrgID, store.RiskSignalFilter{
		SubjectType: risk.SubjectTypePackage, SubjectKey: subjectKey, Limit: 200,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	seen := map[string]bool{}
	for i := range rows {
		if def, ok := risk.LookupDefinition(rows[i].SignalID); ok {
			if rows[i].DocsURL == "" {
				rows[i].DocsURL = def.DocsURL
			}
		}
		seen[rows[i].SignalID] = true
	}
	missing := []string{}
	for _, def := range risk.Registry() {
		if !seen[def.ID] {
			missing = append(missing, def.ID)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"subject_key": subjectKey,
		"signals":     rows,
		"registry":    risk.Registry(),
		"missing":     missing,
		"page":        gin.H{"limit": 200, "offset": 0, "total": total},
	})
}
