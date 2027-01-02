package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) openSecurityIssue(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		Mode             string   `json:"mode"`
		PackageName      string   `json:"package_name"`
		Ecosystem        string   `json:"ecosystem"`
		SourcePath       string   `json:"source_path"`
		MinSeverity      string   `json:"min_severity"`
		VulnerabilityIDs []string `json:"vulnerability_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.Ecosystem = strings.TrimSpace(req.Ecosystem)
	req.SourcePath = strings.TrimSpace(req.SourcePath)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if req.PackageName != "" {
			mode = "package"
		} else {
			mode = "digest"
		}
	}
	if mode != "package" && mode != "digest" {
		fail(c, http.StatusBadRequest, "invalid_body", "mode must be package or digest")
		return
	}
	if mode == "package" && req.PackageName == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "package_name is required for package issue mode")
		return
	}

	ctx := c.Request.Context()
	project, err := s.Store.ProjectByID(ctx, user.OrgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "project not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if project.Status != "active" {
		fail(c, http.StatusConflict, "project_disabled", "project is disabled; re-enable it before running scans or updates")
		return
	}

	stored, updatedIssue, statusCode, errCode, err := s.executeOpenSecurityIssue(
		ctx, user.OrgID, user.ID, project,
		mode, req.PackageName, req.Ecosystem, req.SourcePath, req.MinSeverity, false, req.VulnerabilityIDs,
	)
	if err != nil {
		if statusCode >= 500 && errCode == "internal_error" {
			s.internalError(c, err)
			return
		}
		fail(c, statusCode, errCode, err.Error())
		return
	}
	c.JSON(statusCode, gin.H{"item": stored, "updated": updatedIssue})
}

func (s *Server) executeOpenSecurityIssue(
	ctx context.Context,
	orgID, actorID uuid.UUID,
	project store.Project,
	mode, pkgName, ecosystem, sourcePath, minSeverity string,
	kevOnly bool,
	vulnerabilityIDs []string,
) (store.GitHubAutomationItem, bool, int, string, error) {
	if project.Archived {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "project_archived",
			fmt.Errorf("project is archived; refusing to open GitHub issue")
	}

	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusInternalServerError, "internal_error", err
	}
	if automationConfidential(policy, project) {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "disclosure_confidential",
			fmt.Errorf("%s uses confidential disclosure, so Parcelot keeps vulnerability detail in the control plane and does not open GitHub issues; set the automation policy's disclosure to public to allow them", project.RepoFullName)
	}

	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active write-capable forge connection: %w", err)
	}
	owner, repo := forge.owner, forge.repo
	_, _ = owner, repo

	allFindings, err := s.allProjectFindings(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusInternalServerError, "internal_error", err
	}
	minSev := strings.ToLower(strings.TrimSpace(minSeverity))
	if minSev == "" {
		minSev = "high"
	}
	minRank := automationSeverityRank(minSev)
	wantVulns := map[string]bool{}
	for _, v := range vulnerabilityIDs {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			wantVulns[trimmed] = true
		}
	}

	sevPolicy, err := s.orgSeverityPolicy(ctx, orgID)
	if err != nil {
		sevPolicy = intel.DefaultSeverityPolicy()
	}

	var matched []store.PortfolioFinding
	for _, f := range allFindings {
		if automationSuppressed(f) {
			continue
		}
		eval := intel.EvaluateMatch(sevPolicy, intel.MatchEvaluationInput{
			Severity:     f.Severity,
			KEVExploited: f.KEVExploited,
			MaxEPSS:      f.MaxEPSS,
			SourceKeys:   f.SourceKeys,
		})
		f.EffectiveSeverity = eval.EffectiveSeverity
		if mode == "package" {
			if !strings.EqualFold(f.PackageName, pkgName) {
				continue
			}
			if sourcePath != "" && f.SourcePath != sourcePath {
				continue
			}
			if ecosystem != "" && !strings.EqualFold(f.Ecosystem, ecosystem) {
				continue
			}
			if len(wantVulns) > 0 && !wantVulns[f.VulnerabilityID] {
				continue
			}
		} else if mode == "digest" && kevOnly && !f.KEVExploited {
			continue
		} else if minSev != "all" && automationSeverityRank(f.EffectiveSeverity) < minRank && !f.KEVExploited {
			continue
		}
		matched = append(matched, f)
	}
	if len(matched) == 0 {
		return store.GitHubAutomationItem{}, false, http.StatusConflict, "no_matching_findings",
			fmt.Errorf("no active vulnerability findings match the issue filter")
	}

	vulnIDs, fingerprints, maxSev, hasKEV := summarizeFindingsGroup(matched, vulnerabilityIDs)
	eco := ecosystem
	if eco == "" {
		eco = matched[0].Ecosystem
	}
	var dedupKey, title string
	if mode == "package" {
		dedupKey = fmt.Sprintf("pkg:%s:%s:%s", strings.ToLower(eco), strings.ToLower(pkgName), sourcePath)
		title = fmt.Sprintf("[Parcelot][%s] Security vulnerability in %s@%s (%d advisories)", maxSev, pkgName, matched[0].PackageVersion, len(matched))
	} else {
		dedupKey = fmt.Sprintf("digest:%s", minSev)
		title = fmt.Sprintf("[Parcelot][%s] Security advisories for %s (%d active findings)", maxSev, project.RepoFullName, len(matched))
	}
	body := buildSecurityIssueBody(s.Cfg.PublicBaseURL, project, dedupKey, matched, policy.FixSuggestions)

	labels := buildAutomationLabels(policy.Labels, maxSev, hasKEV)
	forge.ensureLabels(ctx, labels)

	existingNumber := 0
	if item, err := s.Store.GitHubAutomationItemByDedupKey(ctx, orgID, project.ID, "issue", dedupKey); err == nil && item.Status == "open" && item.ExternalNumber > 0 {
		if live, getErr := forge.getIssue(ctx, item.ExternalNumber); getErr == nil && strings.EqualFold(live.State, "open") {
			existingNumber = live.Number
		}
	}
	if existingNumber == 0 {
		marker := fmt.Sprintf("<!-- parcelot:issue-key:%s -->", dedupKey)
		if openIssues, listErr := forge.listIssues(ctx, "parcelot", "open"); listErr == nil {
			for _, iss := range openIssues {
				if strings.Contains(iss.Body, marker) {
					existingNumber = iss.Number
					break
				}
			}
		}
	}

	var iss provider.Issue
	updatedIssue := false
	if existingNumber > 0 {
		iss, err = forge.updateIssue(ctx, existingNumber, title, body, "open", labels)
		updatedIssue = true
	} else {
		iss, err = forge.createIssue(ctx, title, body, labels)
	}
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, http.StatusBadGateway, "github_issue_failed", err
	}
	forge.addLabels(ctx, iss.Number, labels)

	targetPkg := pkgName
	targetEco := eco
	if mode == "digest" {
		targetPkg = "portfolio-digest"
		targetEco = "multi"
	}
	now := time.Now().UTC()
	actorPtr := optionalActorPtr(actorID)
	stored, err := s.Store.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID:               orgID,
		ProjectID:           project.ID,
		Kind:                "issue",
		DedupKey:            dedupKey,
		Status:              "open",
		Title:               iss.Title,
		ExternalNumber:      iss.Number,
		ExternalURL:         iss.HTMLURL,
		PackageName:         targetPkg,
		Ecosystem:           targetEco,
		SourcePath:          sourcePath,
		TargetVersion:       bestTargetForFindings(matched),
		MaxSeverity:         maxSev,
		FindingCount:        len(matched),
		VulnerabilityIDs:    vulnIDs,
		FindingFingerprints: fingerprints,
		CreatedBy:           actorPtr,
		LastSyncedAt:        &now,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, http.StatusInternalServerError, "internal_error", err
	}
	s.Store.Audit(ctx, orgID, actorPtr, "automation.open_issue", fmt.Sprintf("%s#%d", project.RepoFullName, iss.Number))
	statusCode := http.StatusCreated
	if updatedIssue {
		statusCode = http.StatusOK
	}
	return stored, updatedIssue, statusCode, "", nil
}
