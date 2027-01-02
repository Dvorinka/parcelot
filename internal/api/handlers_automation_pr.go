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

	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) openSecurityPR(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req struct {
		PackageName      string                  `json:"package_name"`
		Ecosystem        string                  `json:"ecosystem"`
		SourcePath       string                  `json:"source_path"`
		TargetVersion    string                  `json:"target_version"`
		VulnerabilityIDs []string                `json:"vulnerability_ids"`
		GroupEcosystem   string                  `json:"group_ecosystem"`
		Packages         []GroupedPRPackageInput `json:"packages"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.Ecosystem = strings.TrimSpace(req.Ecosystem)
	req.SourcePath = strings.TrimSpace(req.SourcePath)
	req.TargetVersion = strings.TrimSpace(req.TargetVersion)
	req.GroupEcosystem = normalizeAutomationEcosystem(req.GroupEcosystem)

	if req.GroupEcosystem != "" {
		if !validGroupEcosystem(req.GroupEcosystem) {
			fail(c, http.StatusBadRequest, "invalid_body", "group_ecosystem must be npm, golang, cargo, pypi, maven, gem, composer, or all")
			return
		}
	} else if len(req.Packages) >= 1 {
		for i := range req.Packages {
			req.Packages[i].PackageName = strings.TrimSpace(req.Packages[i].PackageName)
			req.Packages[i].Ecosystem = strings.TrimSpace(req.Packages[i].Ecosystem)
			req.Packages[i].SourcePath = strings.TrimSpace(req.Packages[i].SourcePath)
			req.Packages[i].TargetVersion = strings.TrimSpace(req.Packages[i].TargetVersion)
			if req.Packages[i].PackageName == "" || req.Packages[i].SourcePath == "" {
				fail(c, http.StatusBadRequest, "invalid_body", "packages entries must include package_name and source_path")
				return
			}
		}
	} else if req.PackageName == "" || req.SourcePath == "" {
		fail(c, http.StatusBadRequest, "invalid_body", "package_name and source_path (or group_ecosystem / packages) are required")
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

	if req.GroupEcosystem != "" || len(req.Packages) > 1 {
		stored, updatedPR, patched, skipped, note, statusCode, errCode, execErr := s.executeOpenGroupedSecurityPR(
			ctx, user.OrgID, user.ID, project, req.GroupEcosystem, req.Packages,
		)
		if execErr != nil {
			if statusCode >= 500 && errCode == "internal_error" {
				s.internalError(c, execErr)
				return
			}
			fail(c, statusCode, errCode, execErr.Error())
			return
		}
		c.JSON(statusCode, gin.H{
			"item":             stored,
			"updated":          updatedPR,
			"patch_note":       note,
			"patched_packages": patched,
			"skipped_packages": skipped,
		})
		return
	}

	pkgName := req.PackageName
	ecosystem := req.Ecosystem
	sourcePath := req.SourcePath
	targetVersion := req.TargetVersion
	vulnIDs := req.VulnerabilityIDs
	if len(req.Packages) == 1 {
		pkgName = req.Packages[0].PackageName
		ecosystem = req.Packages[0].Ecosystem
		sourcePath = req.Packages[0].SourcePath
		targetVersion = req.Packages[0].TargetVersion
		vulnIDs = req.Packages[0].VulnerabilityIDs
	}

	stored, updatedPR, note, statusCode, errCode, err := s.executeOpenSecurityPR(
		ctx, user.OrgID, user.ID, project,
		pkgName, ecosystem, sourcePath, targetVersion, vulnIDs,
	)
	if err != nil {
		if statusCode >= 500 && errCode == "internal_error" {
			s.internalError(c, err)
			return
		}
		fail(c, statusCode, errCode, err.Error())
		return
	}
	c.JSON(statusCode, gin.H{"item": stored, "updated": updatedPR, "patch_note": note})
}

func (s *Server) executeOpenSecurityPR(
	ctx context.Context,
	orgID, actorID uuid.UUID,
	project store.Project,
	pkgName, ecosystem, sourcePath, targetVersion string,
	vulnerabilityIDs []string,
) (store.GitHubAutomationItem, bool, string, int, string, error) {
	if project.Archived {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "project_archived",
			fmt.Errorf("project is archived; refusing to modify GitHub repository")
	}

	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active write-capable forge connection: %w", err)
	}
	baseBranch := strings.TrimSpace(project.DefaultBranch)
	if baseBranch == "" {
		repoMeta, metaErr := forge.getRepository(ctx)
		if metaErr != nil {
			return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "github_repo_lookup_failed", metaErr
		}
		baseBranch = repoMeta.DefaultBranch
	}

	allFindings, err := s.allProjectFindings(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusInternalServerError, "internal_error", err
	}
	wantVulns := map[string]bool{}
	for _, v := range vulnerabilityIDs {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			wantVulns[trimmed] = true
		}
	}
	var matched []store.PortfolioFinding
	for _, f := range allFindings {
		if !strings.EqualFold(f.PackageName, pkgName) || f.SourcePath != sourcePath {
			continue
		}
		if ecosystem != "" && normalizeAutomationEcosystem(f.Ecosystem) != normalizeAutomationEcosystem(ecosystem) {
			continue
		}
		if len(wantVulns) > 0 && !wantVulns[f.VulnerabilityID] {
			continue
		}
		matched = append(matched, f)
	}

	if ecosystem == "" && len(matched) > 0 {
		ecosystem = matched[0].Ecosystem
	}
	curVersion := ""
	if len(matched) > 0 {
		curVersion = matched[0].PackageVersion
	}
	if targetVersion == "" {
		perFindingFixed := make([][]string, 0, len(matched))
		for _, f := range matched {
			perFindingFixed = append(perFindingFixed, f.FixedVersions)
		}
		targetVersion = remediation.SelectSafeFixedVersionForGroup(curVersion, perFindingFixed)
	}
	if targetVersion == "" {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "no_fixed_version",
			fmt.Errorf("no patched version is reported for this finding yet; open a tracking issue instead")
	}
	if majors := installedMajors(matched); len(majors) > 1 {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "multiple_installed_majors",
			fmt.Errorf("%s is installed at several major versions (%s) in %s; one manifest pin cannot serve them all", pkgName, strings.Join(majors, ", "), sourcePath)
	}
	sample := store.PortfolioFinding{PackageName: pkgName, Ecosystem: ecosystem}
	if len(matched) > 0 {
		sample = matched[0]
	}
	verified, block := s.vetFixTarget(ctx, sample, sourcePath, targetVersion, func(p string) (string, error) {
		return forge.getFileText(ctx, p, baseBranch)
	})
	if block != nil {
		return store.GitHubAutomationItem{}, false, "", block.status, block.code, block
	}
	targetVersion = verified

	candidates := remediation.ResolvePatchCandidates(ecosystem, sourcePath)
	var patchPath string
	var fileText string
	var fetchErr error
	for _, cand := range candidates {
		txt, fcErr := forge.getFileText(ctx, cand, baseBranch)
		if fcErr == nil {
			patchPath = cand
			fileText = txt
			fetchErr = nil
			break
		}
		if !forge.isNotFound(fcErr) {
			fetchErr = fcErr
			break
		}
		fetchErr = fcErr
	}
	if patchPath == "" {
		return store.GitHubAutomationItem{}, false, "", http.StatusBadGateway, "manifest_fetch_failed",
			fmt.Errorf("could not load target manifest for %s: %v", sourcePath, fetchErr)
	}

	updatedText, changed, note, patchErr := remediation.PatchManifest(patchPath, fileText, pkgName, curVersion, targetVersion, sourcePath)
	if patchErr != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusUnprocessableEntity, "manifest_patch_failed", patchErr
	}
	if !changed {
		return store.GitHubAutomationItem{}, false, "", http.StatusConflict, "manifest_not_directly_patchable", errors.New(note)
	}

	vulnIDs, fingerprints, maxSev, hasKEV := summarizeFindingsGroup(matched, vulnerabilityIDs)
	dirSlug := ""
	if idx := strings.LastIndex(patchPath, "/"); idx > 0 {
		dirSlug = "-" + sanitizeGitBranchSegment(patchPath[:idx])
	}
	dedupKey := fmt.Sprintf("pr:%s:%s:%s", normalizeAutomationEcosystem(ecosystem), strings.ToLower(pkgName), sourcePath)
	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusInternalServerError, "internal_error", err
	}
	confidential := automationConfidential(policy, project)
	branchName := s.automationBranch(ctx, orgID, project.ID, dedupKey, sanitizeGitBranchSegment(pkgName)+dirSlug, confidential)

	commitMsg := fmt.Sprintf("chore(security): bump %s to %s in %s\n\nFixes: %s\nSeverity: %s\nAutomated by Parcelot",
		pkgName, targetVersion, patchPath, strings.Join(vulnIDs, ", "), maxSev)
	prTitle := fmt.Sprintf("chore(security): bump %s to %s (%s)", pkgName, targetVersion, maxSev)
	prBody := buildSecurityPRBody(s.Cfg.PublicBaseURL, project, pkgName, ecosystem, curVersion, targetVersion, patchPath, sourcePath, note, dedupKey, matched, policy.FixSuggestions)
	if confidential {
		commitMsg = fmt.Sprintf("chore(deps): %s in %s\n\nAutomated by Parcelot", bumpPhrase(pkgName, curVersion, targetVersion), patchPath)
		prTitle = confidentialPRTitle(pkgName, curVersion, targetVersion)
		prBody = buildConfidentialPRBody(s.Cfg.PublicBaseURL, project, pkgName, curVersion, targetVersion, patchPath, dedupKey)
	}

	pr, updatedPR, newCommitSHA, statusCode, errCode, err := forge.commitAndOpen(
		ctx, s, baseBranch, branchName,
		commitMsg, prTitle, prBody, map[string]string{patchPath: updatedText},
		automationLabels(policy.Labels, maxSev, hasKEV, confidential),
	)
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", statusCode, errCode, err
	}

	now := time.Now().UTC()
	actorPtr := optionalActorPtr(actorID)
	stored, err := s.Store.UpsertGitHubAutomationItem(ctx, store.GitHubAutomationItem{
		OrgID:               orgID,
		ProjectID:           project.ID,
		Kind:                "pull_request",
		DedupKey:            dedupKey,
		Status:              "open",
		Title:               pr.Title,
		ExternalNumber:      pr.Number,
		ExternalURL:         pr.HTMLURL,
		BranchName:          branchName,
		BaseBranch:          baseBranch,
		CommitSHA:           newCommitSHA,
		PackageName:         pkgName,
		Ecosystem:           ecosystem,
		SourcePath:          sourcePath,
		TargetVersion:       targetVersion,
		MaxSeverity:         maxSev,
		FindingCount:        len(matched),
		VulnerabilityIDs:    vulnIDs,
		FindingFingerprints: fingerprints,
		CreatedBy:           actorPtr,
		LastSyncedAt:        &now,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, "", http.StatusInternalServerError, "internal_error", err
	}
	s.Store.Audit(ctx, orgID, actorPtr, "automation.open_pr", fmt.Sprintf("%s#%d", project.RepoFullName, pr.Number))
	respStatus := http.StatusCreated
	if updatedPR {
		respStatus = http.StatusOK
	}
	return stored, updatedPR, note, respStatus, "", nil
}
