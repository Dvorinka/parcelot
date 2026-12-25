package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

type fixThisWeekAction struct {
	Kind   string         `json:"kind"`
	Label  string         `json:"label"`
	Method string         `json:"method,omitempty"`
	Path   string         `json:"path,omitempty"`
	Body   map[string]any `json:"body,omitempty"`
	Href   string         `json:"href,omitempty"`
}

type fixThisWeekItem struct {
	Rank              int               `json:"rank"`
	ProjectID         uuid.UUID         `json:"project_id"`
	ProjectName       string            `json:"project_name"`
	Ecosystem         string            `json:"ecosystem"`
	PackageName       string            `json:"package_name"`
	PackageVersion    string            `json:"package_version"`
	SourcePath        string            `json:"source_path"`
	VulnerabilityIDs  []string          `json:"vulnerability_ids"`
	SuggestedVersion  string            `json:"suggested_version,omitempty"`
	MaxSeverity       string            `json:"max_severity"`
	EffectiveSeverity string            `json:"effective_severity"`
	KEVExploited      bool              `json:"kev_exploited"`
	MaxEPSS           *float64          `json:"max_epss"`
	Reachability      string            `json:"reachability"`
	FindingCount      int               `json:"finding_count"`
	Critical          int               `json:"critical"`
	High              int               `json:"high"`
	Medium            int               `json:"medium"`
	Low               int               `json:"low"`
	OpenPRURL         string            `json:"open_pr_url,omitempty"`
	Reason            string            `json:"reason"`
	RankReason        string            `json:"rank_reason"`
	Action            fixThisWeekAction `json:"action"`
}

func fixWeekSafeAction(row store.PortfolioPackageGroup) fixThisWeekAction {
	if row.OpenPRURL != "" {
		label := "Review open fix PR"
		if row.OpenPRNumber > 0 {
			label = fmt.Sprintf("Review open fix PR #%d", row.OpenPRNumber)
		}
		return fixThisWeekAction{Kind: "review_pr", Label: label, Href: row.OpenPRURL}
	}
	if row.SuggestedVersion != "" && (row.CanTryPR || row.CanPlanUpdate) {
		return fixThisWeekAction{
			Kind:   "queue_security_fix",
			Label:  fmt.Sprintf("Queue fix plan to %s", row.SuggestedVersion),
			Method: http.MethodPost,
			Path:   fmt.Sprintf("/projects/%s/updates/security-fix", row.ProjectID.String()),
			Body: map[string]any{
				"package_name":   row.PackageName,
				"ecosystem":      row.Ecosystem,
				"source_path":    row.SourcePath,
				"target_version": row.SuggestedVersion,
			},
		}
	}
	vuln := ""
	if len(row.VulnerabilityIDs) > 0 {
		vuln = row.VulnerabilityIDs[0]
	}
	href := "/vulnerabilities"
	if vuln != "" {
		href = "/vulnerabilities?q=" + url.QueryEscape(vuln)
	}
	return fixThisWeekAction{
		Kind:  "review",
		Label: "Review findings",
		Href:  href,
	}
}

func fixWeekReason(row store.PortfolioPackageGroup, severity string) string {
	parts := []string{"Exploited in the wild (CISA KEV)", "reachable from code", "fixable"}
	if row.SuggestedVersion != "" {
		parts = append(parts, "to "+row.SuggestedVersion)
	}
	reason := strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	reason += fmt.Sprintf(" in %s; %d %s (%s severity).", row.SourcePath, row.FindingCount, map[bool]string{true: "finding", false: "findings"}[row.FindingCount == 1], severity)
	if row.PRBlocker != "" {
		reason += " " + row.PRBlocker + "."
	}
	return reason
}

func fixWeekRankReason(row store.PortfolioPackageGroup, severity string) string {
	rank := fmt.Sprintf("Ranked by fixable KEV findings in reachable code: %s severity, %d %s", severity, row.FindingCount, map[bool]string{true: "finding", false: "findings"}[row.FindingCount == 1])
	if row.MaxEPSS != nil {
		rank += fmt.Sprintf(", max EPSS %.2f", *row.MaxEPSS)
	}
	if row.Critical > 0 || row.High > 0 {
		rank += fmt.Sprintf(" (%d critical, %d high)", row.Critical, row.High)
	}
	return rank + "."
}

func (s *Server) fixThisWeek(c *gin.Context) {
	user, _ := currentUser(c)
	limit := 5
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 10 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 10")
			return
		}
		limit = parsed
	}
	ctx := c.Request.Context()
	policy, err := s.orgSeverityPolicy(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, _, _, err := s.Store.PortfolioPackages(ctx, user.OrgID, store.PortfolioFindingsFilter{
		KEVOnly:      true,
		FixableOnly:  true,
		Reachability: "reachable",
		Sort:         "impact",
		Limit:        limit,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	items := make([]fixThisWeekItem, 0, len(rows))
	for i, row := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     row.MaxSeverity,
			KEVExploited: row.KEVExploited,
			MaxEPSS:      row.MaxEPSS,
			SourceKeys:   row.SourceKeys,
		})
		row.EffectiveSeverity = eval.EffectiveSeverity
		severity := row.EffectiveSeverity
		if severity == "" {
			severity = row.MaxSeverity
		}
		vulnIDs := row.VulnerabilityIDs
		if vulnIDs == nil {
			vulnIDs = []string{}
		}
		items = append(items, fixThisWeekItem{
			Rank:              i + 1,
			ProjectID:         row.ProjectID,
			ProjectName:       row.ProjectName,
			Ecosystem:         row.Ecosystem,
			PackageName:       row.PackageName,
			PackageVersion:    row.PackageVersion,
			SourcePath:        row.SourcePath,
			VulnerabilityIDs:  vulnIDs,
			SuggestedVersion:  row.SuggestedVersion,
			MaxSeverity:       row.MaxSeverity,
			EffectiveSeverity: severity,
			KEVExploited:      row.KEVExploited,
			MaxEPSS:           row.MaxEPSS,
			Reachability:      row.Reachability,
			FindingCount:      row.FindingCount,
			Critical:          row.Critical,
			High:              row.High,
			Medium:            row.Medium,
			Low:               row.Low,
			OpenPRURL:         row.OpenPRURL,
			Reason:            fixWeekReason(row, severity),
			RankReason:        fixWeekRankReason(row, severity),
			Action:            fixWeekSafeAction(row),
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"items": items,
		"total": len(items),
		"scope": "exploited-in-the-wild, reachable and fixable findings in the latest default-branch dependency scans",
	})
}
