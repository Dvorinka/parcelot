package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) syncAutomationItems(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		ProjectID *uuid.UUID `json:"project_id"`
	}
	if c.Request.Body != nil {
		_ = c.ShouldBindJSON(&req)
	}
	ctx := c.Request.Context()
	if !s.ensureOptionalProjectRead(c, user, req.ProjectID) {
		return
	}
	synced, merged, closed, syncErrors, err := s.executeSyncAutomationItems(ctx, user.OrgID, req.ProjectID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"synced": synced,
		"merged": merged,
		"closed": closed,
		"errors": syncErrors,
	})
}

func (s *Server) executeSyncAutomationItems(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID) (int, int, int, []string, error) {
	items, err := s.Store.OpenGitHubAutomationItems(ctx, orgID, projectID, "")
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if len(items) == 0 {
		return 0, 0, 0, []string{}, nil
	}

	type projectState struct {
		project      store.Project
		forge        *forgeAutomationClient
		ev           *store.ScanEvidence
		active       map[string]bool
		confidential bool
	}
	cache := map[uuid.UUID]*projectState{}
	loadProjectState := func(pid uuid.UUID) (*projectState, error) {
		if st, ok := cache[pid]; ok {
			return st, nil
		}
		proj, err := s.Store.ProjectByID(ctx, orgID, pid)
		if err != nil {
			return nil, err
		}
		forge, err := s.projectForgeAutomation(ctx, orgID, proj)
		if err != nil {
			return nil, err
		}
		policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, pid)
		if err != nil {
			return nil, err
		}
		st := &projectState{project: proj, forge: forge, confidential: automationConfidential(policy, proj)}
		if ev, evErr := s.Store.LatestScanEvidence(ctx, orgID, pid, "dependency-vulnerabilities"); evErr == nil {
			st.ev = &ev
			rows, fErr := s.allProjectFindings(ctx, orgID, pid)
			if fErr == nil {
				st.active = make(map[string]bool, len(rows))
				for _, r := range rows {
					if r.AssessmentState == "not_affected" || r.AssessmentState == "fixed" {
						continue
					}
					st.active[r.Fingerprint] = true
				}
			}
		}
		cache[pid] = st
		return st, nil
	}

	synced := 0
	merged := 0
	closed := 0
	syncErrors := []string{}
	for _, it := range items {
		pst, err := loadProjectState(it.ProjectID)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("%s#%d: %v", it.PackageName, it.ExternalNumber, err))
			continue
		}
		now := time.Now().UTC()
		if it.Kind == "pull_request" {
			pr, err := pst.forge.getChangeRequest(ctx, it.ExternalNumber)
			if err != nil {
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, err.Error())
				syncErrors = append(syncErrors, fmt.Sprintf("PR #%d: %v", it.ExternalNumber, err))
				continue
			}
			synced++
			nextStatus := "open"
			var closedAt *time.Time
			if pr.Merged {
				nextStatus = "merged"
				closedAt = &now
				merged++
				pst.forge.deleteBranch(ctx, it.BranchName)
			} else if strings.EqualFold(pr.State, "closed") {
				nextStatus = "closed"
				closedAt = &now
				closed++
				pst.forge.deleteBranch(ctx, it.BranchName)
			} else if pst.ev != nil && pst.active != nil && len(it.FindingFingerprints) > 0 && pst.ev.FinishedAt.After(it.UpdatedAt) {
				remaining := 0
				for _, fp := range it.FindingFingerprints {
					if pst.active[fp] {
						remaining++
					}
				}
				if remaining == 0 {
					comment := fmt.Sprintf("Resolved: all %d tracked vulnerabilities are no longer present in the latest Parcelot scan (`%s`). Automatically closing this PR and cleaning up the branch.",
						len(it.FindingFingerprints), pst.ev.ScanRequestID)
					if pst.confidential {
						comment = fmt.Sprintf("The latest Parcelot scan (`%s`) no longer needs this update. Closing this PR and deleting its branch.", pst.ev.ScanRequestID)
					}
					_ = pst.forge.createChangeRequestComment(ctx, pr.Number, comment)
					if _, closeErr := pst.forge.closeChangeRequest(ctx, pr.Number); closeErr == nil {
						nextStatus = "closed"
						closedAt = &now
						closed++
						pst.forge.deleteBranch(ctx, it.BranchName)
					}
				}
			}
			_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, nextStatus, closedAt, "")
			continue
		}

		if it.Kind == "issue" {
			iss, err := pst.forge.getIssue(ctx, it.ExternalNumber)
			if err != nil {
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, err.Error())
				syncErrors = append(syncErrors, fmt.Sprintf("Issue #%d: %v", it.ExternalNumber, err))
				continue
			}
			synced++
			if pst.confidential && pst.forge.gh != nil {
				// Confidential projects keep no public tracking issue, open
				// or closed.
				if _, redactErr := s.redactIssue(ctx, orgID, pst.project, pst.forge.gh, pst.forge.owner, pst.forge.repo, it); redactErr != nil {
					syncErrors = append(syncErrors, redactErr.Error())
				} else {
					closed++
				}
				continue
			}
			if strings.EqualFold(iss.State, "closed") {
				closed++
				_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "closed", &now, "")
				continue
			}
			if pst.ev != nil && pst.active != nil && len(it.FindingFingerprints) > 0 && pst.ev.FinishedAt.After(it.CreatedAt) {
				remaining := 0
				for _, fp := range it.FindingFingerprints {
					if pst.active[fp] {
						remaining++
					}
				}
				if remaining == 0 {
					comment := fmt.Sprintf("Resolved: all %d tracked vulnerabilities are no longer present in the latest Parcelot scan (`%s`). Automatically closing this issue.",
						len(it.FindingFingerprints), pst.ev.ScanRequestID)
					_ = pst.forge.createIssueComment(ctx, iss.Number, comment)
					if _, closeErr := pst.forge.updateIssue(ctx, iss.Number, "", "", "closed", nil); closeErr == nil {
						closed++
						_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "closed", &now, "")
						continue
					}
				}
			}
			_ = s.Store.UpdateGitHubAutomationItemStatus(ctx, orgID, it.ID, "open", nil, "")
		}
	}
	return synced, merged, closed, syncErrors, nil
}

func (s *Server) reconcileProjectAutomation(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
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
	if project.Archived {
		fail(c, http.StatusConflict, "project_archived", "project is archived; refusing to run GitHub security automation")
		return
	}
	summary, err := s.executeReconcileProjectAutomation(ctx, user.OrgID, projectID, user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "automation.reconcile", projectID.String())
	c.JSON(http.StatusOK, summary)
}

func (s *Server) reconcileProjectAutomationAfterScan(ctx context.Context, orgID, projectID, actorID uuid.UUID) {
	summary, err := s.executeReconcileProjectAutomation(ctx, orgID, projectID, actorID)
	if err != nil && s.Log != nil {
		s.Log.Warn("post-scan automation reconcile failed", zap.String("project_id", projectID.String()), zap.Error(err))
		return
	}
	if len(summary.Errors) > 0 && s.Log != nil {
		s.Log.Warn("post-scan automation reported errors", zap.String("project_id", projectID.String()), zap.Strings("errors", summary.Errors))
	}
}

func (s *Server) executeReconcileProjectAutomation(ctx context.Context, orgID, projectID, actorID uuid.UUID) (ReconcileAutomationSummary, error) {
	summary := ReconcileAutomationSummary{Errors: []string{}}
	synced, merged, closed, syncErrs, err := s.executeSyncAutomationItems(ctx, orgID, &projectID)
	if err != nil {
		summary.Errors = append(summary.Errors, err.Error())
	} else {
		summary.Synced = synced
		summary.Merged = merged
		summary.Closed = closed
		summary.Errors = append(summary.Errors, syncErrs...)
	}

	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, projectID)
	if err != nil || (!policy.AutoPREnabled && !policy.AutoIssueEnabled) {
		return summary, nil
	}
	project, err := s.Store.ProjectByID(ctx, orgID, projectID)
	if err != nil || project.Archived || !provider.WriteSupportedProvider(project.Provider) {
		return summary, nil
	}
	confidential := automationConfidential(policy, project)
	if confidential && project.Provider == "github" {
		client, owner, repo, cliErr := s.projectGitHubClient(ctx, orgID, project)
		if cliErr != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("confidential redaction skipped for %s: %v", project.RepoFullName, cliErr))
		} else {
			// Superseded PRs are reopened below only when auto PRs are on.
			redacted, redactErrs := s.redactPublicAutomation(ctx, orgID, project, client, owner, repo, policy.AutoPREnabled)
			summary.Redacted = redacted
			summary.Errors = append(summary.Errors, redactErrs...)
		}
	}
	findings, err := s.allProjectFindings(ctx, orgID, projectID)
	if err != nil {
		return summary, err
	}

	sevPolicy, err := s.orgSeverityPolicy(ctx, orgID)
	if err != nil {
		sevPolicy = intel.DefaultSeverityPolicy()
	}
	var candidates []store.PortfolioFinding
	for _, f := range findings {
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
		candidates = append(candidates, f)
	}
	eligibleFor := func(minSeverity string) []store.PortfolioFinding {
		minRank := automationSeverityRank(minSeverity)
		out := make([]store.PortfolioFinding, 0, len(candidates))
		for _, f := range candidates {
			if policy.KEVOnly {
				if !f.KEVExploited {
					continue
				}
			} else if automationSeverityRank(f.EffectiveSeverity) < minRank && !f.KEVExploited {
				continue
			}
			out = append(out, f)
		}
		return out
	}

	prMinSeverity := policy.PRMinSeverity
	if prMinSeverity == "" {
		prMinSeverity = policy.MinSeverity
	}
	if policy.AutoPREnabled {
		eligible := eligibleFor(prMinSeverity)
		if len(eligible) > 0 {
			openPRs, prListErr := s.Store.OpenGitHubAutomationItems(ctx, orgID, &projectID, "pull_request")
			if prListErr != nil {
				summary.Errors = append(summary.Errors, prListErr.Error())
			} else {
				openCount := len(openPRs)
				openByDedup := make(map[string]store.GitHubAutomationItem, len(openPRs))
				for _, it := range openPRs {
					openByDedup[it.DedupKey] = it
				}

				openGroupedPRForFindings := func(groupSlug string, groupFindings []store.PortfolioFinding, existingGroupPR store.GitHubAutomationItem, hasGroupPR bool) {
					hasUncovered := false
					for _, f := range groupFindings {
						if f.OpenPRNumber == 0 {
							hasUncovered = true
							break
						}
					}
					if !hasUncovered {
						return
					}
					if !hasGroupPR && openCount >= policy.MaxOpenPRs {
						summary.Skipped += len(groupFindings)
						return
					}
					type pkgKey struct {
						eco string
						pkg string
						src string
					}
					pkgInputsMap := map[pkgKey]*GroupedPRPackageInput{}
					var pkgOrder []pkgKey
					for _, f := range groupFindings {
						if f.OpenPRNumber != 0 && (!hasGroupPR || f.OpenPRNumber != existingGroupPR.ExternalNumber) {
							continue
						}
						k := pkgKey{
							eco: normalizeAutomationEcosystem(f.Ecosystem),
							pkg: strings.ToLower(f.PackageName),
							src: f.SourcePath,
						}
						inp, exists := pkgInputsMap[k]
						if !exists {
							inp = &GroupedPRPackageInput{
								PackageName: f.PackageName,
								Ecosystem:   f.Ecosystem,
								SourcePath:  f.SourcePath,
							}
							pkgInputsMap[k] = inp
							pkgOrder = append(pkgOrder, k)
						}
						inp.VulnerabilityIDs = append(inp.VulnerabilityIDs, f.VulnerabilityID)
					}
					if len(pkgOrder) == 0 {
						return
					}
					explicit := make([]GroupedPRPackageInput, 0, len(pkgOrder))
					for _, k := range pkgOrder {
						explicit = append(explicit, *pkgInputsMap[k])
					}
					_, updatedPR, _, skippedPkgs, _, _, code, prErr := s.executeOpenGroupedSecurityPR(
						ctx, orgID, actorID, project, groupSlug, explicit,
					)
					summary.Skipped += len(skippedPkgs)
					if prErr != nil {
						if s.Log != nil {
							s.Log.Debug("auto grouped security PR skipped", zap.String("project_id", projectID.String()), zap.String("group", groupSlug), zap.Error(prErr))
						}
						// No safe fixed version is an expected skip, not an
						// automation failure; the skipped count already records it.
						if code != "manifest_not_directly_patchable" {
							summary.Errors = append(summary.Errors, fmt.Sprintf("%s: %v", groupSlug, prErr))
						}
						return
					}
					if updatedPR {
						summary.UpdatedPRs++
					} else {
						summary.OpenedPRs++
						openCount++
					}
				}

				switch policy.Grouping {
				case "all":
					allEcos := map[string]bool{}
					var singleEco string
					for _, f := range eligible {
						if n := normalizeAutomationEcosystem(f.Ecosystem); n != "" {
							allEcos[n] = true
							singleEco = n
						}
					}
					existingGroupPR, hasGroupPR := openByDedup["pr:group:all"]
					if !hasGroupPR && len(allEcos) == 1 && singleEco != "" {
						existingGroupPR, hasGroupPR = openByDedup["pr:group:"+sanitizeGitBranchSegment(singleEco)]
					}
					openGroupedPRForFindings("all", eligible, existingGroupPR, hasGroupPR)
				case "ecosystem":
					byEco := map[string][]store.PortfolioFinding{}
					for _, f := range eligible {
						eco := normalizeAutomationEcosystem(f.Ecosystem)
						byEco[eco] = append(byEco[eco], f)
					}
					ecos := make([]string, 0, len(byEco))
					for eco := range byEco {
						ecos = append(ecos, eco)
					}
					sort.Strings(ecos)

					for _, eco := range ecos {
						existingGroupPR, hasGroupPR := openByDedup["pr:group:"+eco]
						openGroupedPRForFindings(eco, byEco[eco], existingGroupPR, hasGroupPR)
					}
				default:
					type groupKey struct {
						ecosystem   string
						packageName string
						sourcePath  string
					}
					groups := map[groupKey][]store.PortfolioFinding{}
					var order []groupKey
					for _, f := range eligible {
						if f.OpenPRNumber > 0 {
							continue
						}
						k := groupKey{
							ecosystem:   strings.ToLower(f.Ecosystem),
							packageName: f.PackageName,
							sourcePath:  f.SourcePath,
						}
						if _, seen := groups[k]; !seen {
							order = append(order, k)
						}
						groups[k] = append(groups[k], f)
					}
					for _, k := range order {
						if openCount >= policy.MaxOpenPRs {
							summary.Skipped += len(groups[k])
							continue
						}
						grp := groups[k]
						perFindingFixed := make([][]string, 0, len(grp))
						vulnIDs := make([]string, 0, len(grp))
						for _, f := range grp {
							perFindingFixed = append(perFindingFixed, f.FixedVersions)
							vulnIDs = append(vulnIDs, f.VulnerabilityID)
						}
						targetVer := remediation.SelectSafeFixedVersionForGroup(grp[0].PackageVersion, perFindingFixed)
						if targetVer == "" {
							summary.Skipped++
							continue
						}
						_, updatedPR, _, _, _, prErr := s.executeOpenSecurityPR(
							ctx, orgID, actorID, project,
							k.packageName, grp[0].Ecosystem, k.sourcePath, targetVer, vulnIDs,
						)
						if prErr != nil {
							summary.Skipped++
							if s.Log != nil {
								s.Log.Debug("auto security PR skipped", zap.String("project_id", projectID.String()), zap.String("package", k.packageName), zap.Error(prErr))
							}
							continue
						}
						if updatedPR {
							summary.UpdatedPRs++
						} else {
							summary.OpenedPRs++
							openCount++
						}
					}
				}
			}
		}
	}

	if policy.AutoIssueEnabled && !confidential {
		issueMinSeverity := policy.IssueMinSeverity
		if issueMinSeverity == "" {
			issueMinSeverity = policy.MinSeverity
		}
		if len(eligibleFor(issueMinSeverity)) > 0 {
			_, updatedIssue, _, _, issErr := s.executeOpenSecurityIssue(
				ctx, orgID, actorID, project, "digest", "", "", "", issueMinSeverity, policy.KEVOnly, nil,
			)
			if issErr != nil {
				summary.Errors = append(summary.Errors, issErr.Error())
			} else if updatedIssue {
				summary.UpdatedIssues++
			} else {
				summary.OpenedIssues++
			}
		}
	}
	return summary, nil
}
