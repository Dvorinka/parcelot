package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/reports"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/store"
)

var branchUnsafePattern = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeGitBranchSegment(raw string) string {
	cleaned := branchUnsafePattern.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "-")
	cleaned = strings.Trim(cleaned, "-.")
	if cleaned == "" {
		cleaned = "dep"
	}
	if len(cleaned) > 64 {
		cleaned = strings.TrimRight(cleaned[:64], "-.")
	}
	return cleaned
}

// automationSuppressed reports findings Parcelot must not open fix PRs or
// issues for: resolved by assessment, or deferred by a time-boxed `affected`
// decision such as `@parcelot ignore` (expired assessments never reach here).
func automationSuppressed(f store.PortfolioFinding) bool {
	if evidence.NotAffectedRangeEvaluation(f.RangeEvaluation) {
		return true
	}
	switch f.AssessmentState {
	case "not_affected", "fixed":
		return true
	case "affected":
		return f.AssessmentExpiresAt != nil
	}
	return false
}

func automationSeverityRank(sev string) int {
	switch intel.NormalizeSeverity(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func severityLabelName(sev string) string {
	switch intel.NormalizeSeverity(sev) {
	case "CRITICAL":
		return "severity:critical"
	case "HIGH":
		return "severity:high"
	case "MEDIUM":
		return "severity:medium"
	case "LOW":
		return "severity:low"
	default:
		return "severity:unknown"
	}
}

func (s *Server) parsePortfolioFindingsFilter(c *gin.Context, projectID *uuid.UUID, limit, offset int) (store.PortfolioFindingsFilter, bool) {
	var severities []string
	for _, raw := range c.QueryArray("severity") {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				severities = append(severities, trimmed)
			}
		}
	}
	fixable, ok := parseBoolQuery(c, "fixable")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	kev, ok := parseBoolQuery(c, "kev")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	unassessed, ok := parseBoolQuery(c, "unassessed")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	includeSuppressed, ok := parseBoolQuery(c, "include_suppressed")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	var rangeEvaluations []string
	for _, raw := range c.QueryArray("range_evaluation") {
		for _, part := range strings.Split(raw, ",") {
			value := strings.TrimSpace(part)
			if value == "" {
				continue
			}
			if !evidence.ValidRangeEvaluation(value) {
				fail(c, http.StatusBadRequest, "invalid_range_evaluation", "unsupported range_evaluation filter value")
				return store.PortfolioFindingsFilter{}, false
			}
			rangeEvaluations = append(rangeEvaluations, value)
		}
	}
	var assessmentStatesFilter []string
	for _, raw := range c.QueryArray("assessment_state") {
		for _, part := range strings.Split(raw, ",") {
			value := strings.ToLower(strings.TrimSpace(part))
			if value == "" {
				continue
			}
			if value == "unassessed" {
				assessmentStatesFilter = append(assessmentStatesFilter, "")
				continue
			}
			if !assessmentStates[value] {
				fail(c, http.StatusBadRequest, "invalid_assessment_state", "assessment_state must be unassessed, under_investigation, affected, fixed, or not_affected")
				return store.PortfolioFindingsFilter{}, false
			}
			assessmentStatesFilter = append(assessmentStatesFilter, value)
		}
	}
	hasPR, ok := parseOptionalBoolQuery(c, "has_pr")
	if !ok {
		return store.PortfolioFindingsFilter{}, false
	}
	exposure := strings.ToLower(strings.TrimSpace(c.Query("exposure")))
	switch exposure {
	case "", store.ExposureRuntime, store.ExposureDevelopment, store.ExposureUnknown:
	default:
		fail(c, http.StatusBadRequest, "invalid_exposure", "exposure must be runtime, development, or unknown")
		return store.PortfolioFindingsFilter{}, false
	}
	reachability := strings.ToLower(strings.TrimSpace(c.Query("reachability")))
	switch reachability {
	case "", "reachable", "imported", "unreachable", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_reachability", "reachability must be reachable, imported, unreachable, or unknown")
		return store.PortfolioFindingsFilter{}, false
	}
	environment := strings.ToLower(strings.TrimSpace(c.Query("environment")))
	switch environment {
	case "", "production", "staging", "development", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_environment", "environment must be production, staging, development, or unknown")
		return store.PortfolioFindingsFilter{}, false
	}
	sourceKey := strings.TrimSpace(c.Query("source"))
	if sourceKey != "" {
		if _, exists := s.intelligenceDefinition(sourceKey); !exists {
			fail(c, http.StatusBadRequest, "invalid_source", "source must be a valid intelligence mirror key")
			return store.PortfolioFindingsFilter{}, false
		}
	}
	return store.PortfolioFindingsFilter{
		ProjectID:         projectID,
		Severities:        severities,
		Ecosystem:         strings.TrimSpace(c.Query("ecosystem")),
		FixableOnly:       fixable,
		KEVOnly:           kev,
		UnassessedOnly:    unassessed,
		IncludeSuppressed: includeSuppressed,
		RangeEvaluations:  rangeEvaluations,
		AssessmentStates:  assessmentStatesFilter,
		HasPR:             hasPR,
		Source:            sourceKey,
		PackageName:       strings.TrimSpace(c.Query("package_name")),
		SourcePath:        strings.TrimSpace(c.Query("source_path")),
		Exposure:          exposure,
		Reachability:      reachability,
		Environment:       environment,
		Sort:              strings.TrimSpace(c.Query("sort")),
		Query:             strings.TrimSpace(c.Query("q")),
		Limit:             limit,
		Offset:            offset,
	}, true
}

func (s *Server) orgSeverityPolicy(ctx context.Context, orgID uuid.UUID) (intel.SeverityPolicy, error) {
	rec, err := s.Store.SeverityPolicy(ctx, orgID)
	if err != nil {
		return intel.SeverityPolicy{}, err
	}
	return rec.SeverityPolicy, nil
}

func (s *Server) listPortfolioFindings(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	if format != "" && format != "json" && format != "csv" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be json or csv")
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	filter, ok := s.parsePortfolioFindingsFilter(c, projectID, limit, offset)
	if !ok {
		return
	}
	switch strings.ToLower(filter.Sort) {
	case "", "risk", "epss", "severity", "package", "repo", "environment":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be risk, epss, severity, package, repo, or environment")
		return
	}
	if format == "csv" {
		filter.Limit = 5000
		filter.Offset = 0
		policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
		if err != nil {
			s.internalError(c, err)
			return
		}
		rows, _, _, err := s.Store.PortfolioFindings(c.Request.Context(), user.OrgID, filter)
		if err != nil {
			s.internalError(c, err)
			return
		}
		streamCSV(c, "parcelot-findings.csv", []string{
			"vulnerability_id", "severity", "effective_severity", "kev_exploited", "max_epss", "project",
			"package_name", "package_version", "ecosystem", "source_path",
			"fixed_versions", "range_evaluation", "assessment_state", "active", "open_pr_url", "summary", "exposure", "reachability", "reachability_source",
			"evidence_grade", "evidence_verification", "evidence_rationale", "counterevidence",
			"cwes", "reachability_tier",
		}, func(w csvRowWriter) error {
			for _, f := range rows {
				eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
					Severity:     f.Severity,
					KEVExploited: f.KEVExploited,
					MaxEPSS:      f.MaxEPSS,
					SourceKeys:   f.SourceKeys,
				})
				epss := ""
				if f.MaxEPSS != nil {
					epss = fmt.Sprintf("%.4f", *f.MaxEPSS)
				}
				kev := "false"
				if f.KEVExploited {
					kev = "true"
				}
				if err := w.Write([]string{
					reports.NeutralizeCSVCell(f.VulnerabilityID),
					f.Severity,
					eval.EffectiveSeverity,
					kev,
					epss,
					reports.NeutralizeCSVCell(f.ProjectName),
					reports.NeutralizeCSVCell(f.PackageName),
					f.PackageVersion,
					f.Ecosystem,
					reports.NeutralizeCSVCell(f.SourcePath),
					strings.Join(f.FixedVersions, ";"),
					f.RangeEvaluation,
					f.AssessmentState,
					fmt.Sprintf("%t", f.Active),
					f.OpenPRURL,
					reports.NeutralizeCSVCell(f.Summary),
					f.Exposure,
					f.Reachability,
					f.ReachabilitySource,
					fmt.Sprint(f.EvidenceQuality.Grade),
					f.EvidenceQuality.Verification,
					reports.NeutralizeCSVCell(f.EvidenceQuality.Rationale),
					reports.NeutralizeCSVCell(strings.Join(f.EvidenceQuality.Counterevidence, " | ")),
					strings.Join(f.CWEs, ";"), f.ReachabilityTier,
				}); err != nil {
					return err
				}
			}
			return nil
		})
		return
	}
	policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.PortfolioFindings(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	snapshot := s.latestIntelligenceSnapshotRef(c.Request.Context(), user.OrgID)
	for i := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     rows[i].Severity,
			KEVExploited: rows[i].KEVExploited,
			MaxEPSS:      rows[i].MaxEPSS,
			SourceKeys:   rows[i].SourceKeys,
		})
		rows[i].EffectiveSeverity = eval.EffectiveSeverity
		vec := ""
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rows[i].SeveritySource)), "CVSS:4.") {
			vec = strings.TrimSpace(rows[i].SeveritySource)
		}
		ssvc := intel.EvaluateSSVC(intel.SSVCInput{
			Severity:         rows[i].EffectiveSeverity,
			KEVExploited:     rows[i].KEVExploited,
			MaxEPSS:          rows[i].MaxEPSS,
			Reachability:     rows[i].Reachability,
			ReachabilityTier: rows[i].ReachabilityTier,
			Exposure:         rows[i].Exposure,
			CVSSV4Vector:     vec,
		})
		rows[i].SSVCDecision = ssvc.Decision
		rows[i].SSVC = &ssvc
		rows[i].CVSSV4Score = ssvc.CVSSV4Score
		rows[i].CVSSV4Vector = ssvc.CVSSV4Vector
		if snapshot != nil {
			rows[i].IntelligenceSnapshotID = snapshot.SnapshotID
		}
	}
	writeJSONETag(c, gin.H{
		"findings":              rows,
		"summary":               summary,
		"intelligence_snapshot": snapshot,
		"page":                  gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) listPortfolioPackages(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	if limit > 200 {
		fail(c, http.StatusBadRequest, "invalid_limit", "package group limit must be between 1 and 200")
		return
	}
	filter, ok := s.parsePortfolioFindingsFilter(c, projectID, limit, offset)
	if !ok {
		return
	}
	switch strings.ToLower(filter.Sort) {
	case "", "risk", "impact", "epss", "package", "environment":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be risk, impact, epss, package, or environment")
		return
	}
	policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.PortfolioPackages(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for i := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     rows[i].MaxSeverity,
			KEVExploited: rows[i].KEVExploited,
			MaxEPSS:      rows[i].MaxEPSS,
			SourceKeys:   rows[i].SourceKeys,
		})
		rows[i].EffectiveSeverity = eval.EffectiveSeverity
	}
	writeJSONETag(c, gin.H{
		"packages": rows,
		"summary":  summary,
		"page":     gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

func (s *Server) listPortfolioAdvisories(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := boundedPageParams(c, 25, 200)
	if !ok {
		return
	}
	filter, ok := s.parsePortfolioFindingsFilter(c, projectID, limit, offset)
	if !ok {
		return
	}
	switch strings.ToLower(filter.Sort) {
	case "", "risk", "repos", "packages", "epss", "advisory", "environment":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be risk, repos, packages, epss, advisory, or environment")
		return
	}
	policy, err := s.orgSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.PortfolioAdvisories(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for i := range rows {
		eval := intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
			Severity:     rows[i].Severity,
			KEVExploited: rows[i].KEVExploited,
			MaxEPSS:      rows[i].MaxEPSS,
			SourceKeys:   rows[i].SourceKeys,
		})
		rows[i].EffectiveSeverity = eval.EffectiveSeverity
	}
	writeJSONETag(c, gin.H{
		"advisories": rows,
		"summary":    summary,
		"page":       gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
