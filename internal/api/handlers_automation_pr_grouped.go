package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/github"
	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) executeOpenGroupedSecurityPR(
	ctx context.Context,
	orgID, actorID uuid.UUID,
	project store.Project,
	groupEcosystem string,
	explicitPackages []GroupedPRPackageInput,
) (store.GitHubAutomationItem, bool, []GroupedPRPatchResult, []GroupedPRSkipResult, string, int, string, error) {
	if project.Archived {
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "project_archived",
			fmt.Errorf("project is archived; refusing to modify GitHub repository")
	}

	forge, err := s.projectForgeAutomation(ctx, orgID, project)
	if err != nil {
		if provider.IsWriteUnsupported(err) {
			return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "provider_write_unsupported", err
		}
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "github_connection_required",
			fmt.Errorf("project has no active write-capable forge connection: %w", err)
	}
	owner, repo := forge.owner, forge.repo
	_ = owner
	_ = repo
	baseBranch := strings.TrimSpace(project.DefaultBranch)
	if baseBranch == "" {
		repoMeta, metaErr := forge.getRepository(ctx)
		if metaErr != nil {
			return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusBadGateway, "github_repo_lookup_failed", metaErr
		}
		baseBranch = repoMeta.DefaultBranch
	}

	allFindings, err := s.allProjectFindings(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusInternalServerError, "internal_error", err
	}

	type pkgTarget struct {
		key           string
		packageName   string
		ecosystem     string
		sourcePath    string
		curVersion    string
		targetVersion string
		vulnIDs       []string
		matched       []store.PortfolioFinding
	}
	groupEco := normalizeAutomationEcosystem(groupEcosystem)

	var targets []*pkgTarget
	targetMap := map[string]*pkgTarget{}
	ensureTarget := func(eco, pkgName, sourcePath string) *pkgTarget {
		normEco := normalizeAutomationEcosystem(eco)
		k := normEco + "\x00" + strings.ToLower(pkgName) + "\x00" + sourcePath
		if t, ok := targetMap[k]; ok {
			return t
		}
		t := &pkgTarget{
			key:         k,
			packageName: pkgName,
			ecosystem:   eco,
			sourcePath:  sourcePath,
		}
		targetMap[k] = t
		targets = append(targets, t)
		return t
	}

	if len(explicitPackages) > 0 {
		for _, inp := range explicitPackages {
			t := ensureTarget(inp.Ecosystem, inp.PackageName, inp.SourcePath)
			if inp.TargetVersion != "" {
				t.targetVersion = inp.TargetVersion
			}
			wantVulns := map[string]bool{}
			for _, v := range inp.VulnerabilityIDs {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					wantVulns[trimmed] = true
					t.vulnIDs = append(t.vulnIDs, trimmed)
				}
			}
			for _, f := range allFindings {
				if automationSuppressed(f) {
					continue
				}
				if !strings.EqualFold(f.PackageName, inp.PackageName) || f.SourcePath != inp.SourcePath {
					continue
				}
				if inp.Ecosystem != "" && normalizeAutomationEcosystem(f.Ecosystem) != normalizeAutomationEcosystem(inp.Ecosystem) {
					continue
				}
				if len(wantVulns) > 0 && !wantVulns[f.VulnerabilityID] {
					continue
				}
				if t.ecosystem == "" {
					t.ecosystem = f.Ecosystem
				}
				if t.curVersion == "" {
					t.curVersion = f.PackageVersion
				}
				t.matched = append(t.matched, f)
			}
		}
	} else {
		for _, f := range allFindings {
			if automationSuppressed(f) {
				continue
			}
			normEco := normalizeAutomationEcosystem(f.Ecosystem)
			if groupEco != "" && groupEco != "all" && normEco != groupEco {
				continue
			}
			t := ensureTarget(f.Ecosystem, f.PackageName, f.SourcePath)
			if t.curVersion == "" {
				t.curVersion = f.PackageVersion
			}
			t.matched = append(t.matched, f)
		}
	}

	if len(targets) == 0 {
		return store.GitHubAutomationItem{}, false, nil, nil, "", http.StatusConflict, "no_matching_findings",
			fmt.Errorf("no active vulnerability findings match the grouped PR filter")
	}

	// Fixes are chosen within the installed major, so a package installed at
	// several majors in one source becomes one target per major.
	split := make([]*pkgTarget, 0, len(targets))
	for _, t := range targets {
		groups := splitByInstalledMajor(t.matched)
		if len(groups) <= 1 {
			split = append(split, t)
			continue
		}
		for _, g := range groups {
			c := *t
			c.key = t.key + "\x00" + g[0].PackageVersion
			c.matched = g
			c.curVersion = g[0].PackageVersion
			split = append(split, &c)
		}
	}
	targets = split

	sort.Slice(targets, func(i, j int) bool {
		if targets[i].ecosystem != targets[j].ecosystem {
			return normalizeAutomationEcosystem(targets[i].ecosystem) < normalizeAutomationEcosystem(targets[j].ecosystem)
		}
		if !strings.EqualFold(targets[i].packageName, targets[j].packageName) {
			return strings.ToLower(targets[i].packageName) < strings.ToLower(targets[j].packageName)
		}
		if targets[i].sourcePath != targets[j].sourcePath {
			return targets[i].sourcePath < targets[j].sourcePath
		}
		return targets[i].curVersion < targets[j].curVersion
	})

	manifestFiles := map[string]string{}
	missingManifests := map[string]error{}
	dirtyFiles := map[string]bool{}
	loadManifest := func(cand string) (string, error) {
		if content, ok := manifestFiles[cand]; ok {
			return content, nil
		}
		if prevErr, missing := missingManifests[cand]; missing {
			return "", prevErr
		}
		txt, fcErr := forge.getFileText(ctx, cand, baseBranch)
		if fcErr != nil {
			missingManifests[cand] = fcErr
			return "", fcErr
		}
		manifestFiles[cand] = txt
		return txt, nil
	}

	patched := []GroupedPRPatchResult{}
	skipped := []GroupedPRSkipResult{}
	var patchedFindings []store.PortfolioFinding
	var fallbackVulnIDs []string
	pinned := map[string]string{}

	for _, t := range targets {
		if t.targetVersion == "" {
			perFindingFixed := make([][]string, 0, len(t.matched))
			for _, f := range t.matched {
				perFindingFixed = append(perFindingFixed, f.FixedVersions)
			}
			t.targetVersion = remediation.SelectSafeFixedVersionForGroup(t.curVersion, perFindingFixed)
		}
		if t.targetVersion == "" {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      "no safe fixed version reported",
			})
			continue
		}
		sample := store.PortfolioFinding{PackageName: t.packageName, Ecosystem: t.ecosystem}
		if len(t.matched) > 0 {
			sample = t.matched[0]
		}
		verified, block := s.vetFixTarget(ctx, sample, t.sourcePath, t.targetVersion, loadManifest)
		if block != nil {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      block.reason,
			})
			continue
		}
		t.targetVersion = verified

		cands := remediation.ResolvePatchCandidates(t.ecosystem, t.sourcePath)
		var patchPath, currentText string
		var fetchErr error
		for _, cand := range cands {
			txt, lErr := loadManifest(cand)
			if lErr == nil {
				patchPath = cand
				currentText = txt
				fetchErr = nil
				break
			}
			fetchErr = lErr
			if !forge.isNotFound(lErr) {
				break
			}
		}
		if patchPath == "" {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      fmt.Sprintf("could not load target manifest: %v", fetchErr),
			})
			continue
		}

		pinKey := patchPath + "\x00" + strings.ToLower(t.packageName)
		if prev, ok := pinned[pinKey]; ok {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      fmt.Sprintf("%s is already pinned to %s in %s for another installed major; one manifest entry cannot serve both", t.packageName, prev, patchPath),
			})
			continue
		}

		updatedText, changed, note, patchErr := remediation.PatchManifest(
			patchPath, currentText, t.packageName, t.curVersion, t.targetVersion, t.sourcePath,
		)
		if patchErr != nil {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      patchErr.Error(),
			})
			continue
		}
		if !changed {
			skipped = append(skipped, GroupedPRSkipResult{
				PackageName: t.packageName,
				Ecosystem:   t.ecosystem,
				SourcePath:  t.sourcePath,
				Reason:      note,
			})
			continue
		}

		manifestFiles[patchPath] = updatedText
		dirtyFiles[patchPath] = true
		pinned[pinKey] = t.targetVersion
		patched = append(patched, GroupedPRPatchResult{
			PackageName:    t.packageName,
			Ecosystem:      t.ecosystem,
			SourcePath:     t.sourcePath,
			ManifestPath:   patchPath,
			CurrentVersion: t.curVersion,
			TargetVersion:  t.targetVersion,
			Note:           note,
		})
		patchedFindings = append(patchedFindings, t.matched...)
		fallbackVulnIDs = append(fallbackVulnIDs, t.vulnIDs...)
	}

	if len(patched) == 0 {
		firstReason := "no dependencies could be directly patched in manifests"
		if len(skipped) > 0 {
			firstReason = fmt.Sprintf("%d packages skipped (first: %s: %s)", len(skipped), skipped[0].PackageName, skipped[0].Reason)
		}
		return store.GitHubAutomationItem{}, false, patched, skipped, "", http.StatusConflict, "manifest_not_directly_patchable", errors.New(firstReason)
	}

	ecoSet := map[string]bool{}
	var onlyEco string
	for _, p := range patched {
		n := normalizeAutomationEcosystem(p.Ecosystem)
		if n != "" {
			ecoSet[n] = true
			onlyEco = n
		}
	}

	var slug, label, storedEco string
	switch {
	case groupEco != "" && groupEco != "all":
		slug = sanitizeGitBranchSegment(groupEco)
		label = groupEco
		storedEco = groupEco
	case len(ecoSet) == 1 && onlyEco != "":
		slug = sanitizeGitBranchSegment(onlyEco)
		label = onlyEco
		storedEco = onlyEco
	case groupEco == "all":
		slug = "all"
		label = "multi-ecosystem"
		storedEco = "multi"
	default:
		slug = "batch"
		label = "batch"
		storedEco = "multi"
	}

	dedupKey := "pr:group:" + slug
	policy, err := s.Store.GitHubAutomationPolicy(ctx, orgID, project.ID)
	if err != nil {
		return store.GitHubAutomationItem{}, false, patched, skipped, "", http.StatusInternalServerError, "internal_error", err
	}
	confidential := automationConfidential(policy, project)
	branchName := s.automationBranch(ctx, orgID, project.ID, dedupKey, "group-"+slug, confidential)

	sortedDirtyPaths := make([]string, 0, len(dirtyFiles))
	fileUpdates := make(map[string]string, len(dirtyFiles))
	for p := range dirtyFiles {
		sortedDirtyPaths = append(sortedDirtyPaths, p)
		fileUpdates[p] = manifestFiles[p]
	}
	sort.Strings(sortedDirtyPaths)

	vulnIDs, fingerprints, maxSev, hasKEV := summarizeFindingsGroup(patchedFindings, fallbackVulnIDs)
	summaryNote := fmt.Sprintf("patched %d packages across %d manifests (%d skipped)", len(patched), len(sortedDirtyPaths), len(skipped))

	commitMsg := fmt.Sprintf("chore(security): update %d %s packages\n\nFixes: %s\nSeverity: %s\nAutomated by Parcelot",
		len(patched), label, strings.Join(vulnIDs, ", "), maxSev)
	prTitle := fmt.Sprintf("chore(security): update %d %s packages (%s)", len(patched), label, maxSev)
	prBody := buildGroupedSecurityPRBody(s.Cfg.PublicBaseURL, project, label, dedupKey, patched, skipped, patchedFindings, policy.FixSuggestions)
	if confidential {
		commitMsg = fmt.Sprintf("chore(deps): update %d %s packages\n\nAutomated by Parcelot", len(patched), label)
		prTitle = confidentialGroupedPRTitle(len(patched), label)
		prBody = buildConfidentialGroupedPRBody(s.Cfg.PublicBaseURL, project, label, dedupKey, patched, len(skipped))
	}

	pr, updatedPR, newCommitSHA, statusCode, errCode, err := forge.commitAndOpen(
		ctx, s, baseBranch, branchName,
		commitMsg, prTitle, prBody, fileUpdates,
		automationLabels(policy.Labels, maxSev, hasKEV, confidential),
	)
	if err != nil {
		return store.GitHubAutomationItem{}, false, patched, skipped, "", statusCode, errCode, err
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
		PackageName:         fmt.Sprintf("%s (%d packages)", label, len(patched)),
		Ecosystem:           storedEco,
		SourcePath:          strings.Join(sortedDirtyPaths, ", "),
		TargetVersion:       fmt.Sprintf("%d updates", len(patched)),
		MaxSeverity:         maxSev,
		FindingCount:        len(patchedFindings),
		VulnerabilityIDs:    vulnIDs,
		FindingFingerprints: fingerprints,
		CreatedBy:           actorPtr,
		LastSyncedAt:        &now,
	})
	if err != nil {
		return store.GitHubAutomationItem{}, false, patched, skipped, "", http.StatusInternalServerError, "internal_error", err
	}
	s.Store.Audit(ctx, orgID, actorPtr, "automation.open_grouped_pr", fmt.Sprintf("%s#%d packages=%d", project.RepoFullName, pr.Number, len(patched)))
	respStatus := http.StatusCreated
	if updatedPR {
		respStatus = http.StatusOK
	}
	return stored, updatedPR, patched, skipped, summaryNote, respStatus, "", nil
}

func (s *Server) commitAndOpenGitHubPR(
	ctx context.Context,
	ghClient *github.Client,
	owner, repo, baseBranch, branchName, commitMsg, prTitle, prBody string,
	fileUpdates map[string]string,
	labels []string,
) (github.PullRequest, bool, string, int, string, error) {
	baseRef, err := ghClient.GetRef(ctx, owner, repo, "heads/"+baseBranch)
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_failed", err
	}
	baseCommit, err := ghClient.GetGitCommit(ctx, owner, repo, baseRef.Object.SHA)
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_commit_lookup_failed", err
	}

	paths := make([]string, 0, len(fileUpdates))
	for p := range fileUpdates {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	treeEntries := make([]github.GitTreeUpdateEntry, 0, len(paths))
	for _, p := range paths {
		blobSHA, bErr := ghClient.CreateBlob(ctx, owner, repo, fileUpdates[p])
		if bErr != nil {
			return github.PullRequest{}, false, "", http.StatusBadGateway, "github_blob_failed", bErr
		}
		treeEntries = append(treeEntries, github.GitTreeUpdateEntry{
			Path: p,
			Mode: "100644",
			Type: "blob",
			SHA:  blobSHA,
		})
	}

	treeSHA, err := ghClient.CreateTree(ctx, owner, repo, baseCommit.Tree.SHA, treeEntries)
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_tree_failed", err
	}
	newCommitSHA, err := ghClient.CreateCommit(ctx, owner, repo, commitMsg, treeSHA, []string{baseRef.Object.SHA})
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_commit_failed", err
	}

	if _, err := ghClient.GetRef(ctx, owner, repo, "heads/"+branchName); err == nil {
		if _, err := ghClient.UpdateRef(ctx, owner, repo, "heads/"+branchName, newCommitSHA, true); err != nil {
			return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_update_failed", err
		}
	} else if github.IsHTTPStatus(err, http.StatusNotFound) {
		if _, err := ghClient.CreateRef(ctx, owner, repo, "heads/"+branchName, newCommitSHA); err != nil {
			return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_create_failed", err
		}
	} else {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_ref_check_failed", err
	}

	ensureRepositoryLabels(ctx, ghClient, owner, repo, labels)

	existingPRs, err := ghClient.ListPullRequests(ctx, owner, repo, owner+":"+branchName, "open")
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_pr_list_failed", err
	}
	var pr github.PullRequest
	updatedPR := false
	if len(existingPRs) > 0 {
		pr, err = ghClient.UpdatePullRequest(ctx, owner, repo, existingPRs[0].Number, prTitle, prBody)
		updatedPR = true
	} else {
		pr, err = ghClient.CreatePullRequest(ctx, owner, repo, github.CreatePullRequestInput{
			Title: prTitle,
			Head:  branchName,
			Base:  baseBranch,
			Body:  prBody,
		})
	}
	if err != nil {
		return github.PullRequest{}, false, "", http.StatusBadGateway, "github_pr_failed", err
	}
	_ = ghClient.AddLabels(ctx, owner, repo, pr.Number, labels)
	return pr, updatedPR, newCommitSHA, 0, "", nil
}
