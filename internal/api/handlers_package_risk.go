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

type packageRiskIdentity struct {
	Ecosystem string `json:"ecosystem"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
}

// listRiskyPackages returns active package risk-signal groups for the board
// lens, ordered by worst severity then signal count.
func (s *Server) listRiskyPackages(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 50, 200)
	if !ok {
		return
	}
	q := strings.TrimSpace(c.Query("q"))
	if len(q) > 200 || strings.ContainsRune(q, 0) {
		fail(c, http.StatusBadRequest, "invalid_query", "q must be at most 200 characters")
		return
	}
	signalID := strings.TrimSpace(c.Query("signal_id"))
	if len(signalID) > 128 || strings.ContainsAny(signalID, "\r\n\x00") {
		fail(c, http.StatusBadRequest, "invalid_signal_id", "signal_id must be at most 128 single-line characters")
		return
	}
	packages, summary, total, err := s.Store.RiskyPackages(c.Request.Context(), user.OrgID, store.RiskyPackageFilter{
		Query: q, SignalID: signalID, Limit: limit, Offset: offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"packages": packages,
		"summary":  summary,
		"page":     gin.H{"limit": limit, "offset": offset, "total": total},
	})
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
	var pkg *packageRiskIdentity
	if ecosystem, namespace, name, version, ok := store.ParsePackagePURL(subjectKey); ok {
		pkg = &packageRiskIdentity{Ecosystem: ecosystem, Namespace: namespace, Name: name, Version: version, PURL: subjectKey}
	}
	inventory, err := s.Store.PackageRiskInventory(c.Request.Context(), user.OrgID, subjectKey)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"subject_key":  subjectKey,
		"package":      pkg,
		"signals":      rows,
		"versions":     inventory.Versions,
		"repositories": inventory.Repositories,
		"registry":     risk.Registry(),
		"missing":      missing,
		"page":         gin.H{"limit": 200, "offset": 0, "total": total},
	})
}
