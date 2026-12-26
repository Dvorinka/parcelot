package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/updatecontract"
)

type portfolioConsolidateRequest struct {
	PackageName   string   `json:"package_name"`
	Namespace     string   `json:"namespace"`
	Ecosystem     string   `json:"ecosystem"`
	TargetVersion string   `json:"target_version"`
	ProjectIDs    []string `json:"project_ids"`
	EngineVersion string   `json:"engine_version"`
}

type portfolioConsolidateResult struct {
	ProjectID       uuid.UUID  `json:"project_id"`
	RepoFullName    string     `json:"repo_full_name"`
	Status          string     `json:"status"`
	Reason          string     `json:"reason"`
	FromVersions    []string   `json:"from_versions"`
	SourcePaths     []string   `json:"source_paths"`
	UpdateRequestID *uuid.UUID `json:"update_request_id,omitempty"`
	TargetPaths     []string   `json:"target_paths"`
}

func normalizeConsolidateEcosystem(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "go":
		return "golang"
	case "rubygems":
		return "gem"
	case "crates.io":
		return "cargo"
	case "packagist":
		return "composer"
	default:
		return v
	}
}

func validConsolidateEcosystem(ecosystem string) bool {
	switch ecosystem {
	case "npm", "golang", "pypi", "cargo", "gem", "composer", "maven", "nuget", "pub", "docker", "githubactions", "terraform":
		return true
	default:
		return false
	}
}

func (s *Server) projectAllowsPermission(ctx context.Context, user store.User, projectID uuid.UUID, minPerm string) (bool, error) {
	if roleRank(user.Role) >= roleRank("admin") {
		return true, nil
	}
	perm, exists, err := s.Store.EffectiveProjectPermission(ctx, user.OrgID, user.ID, projectID)
	if err != nil {
		return false, err
	}
	return exists && store.ProjectPermissionRank(perm) >= store.ProjectPermissionRank(minPerm), nil
}

func (s *Server) consolidatePortfolioSprawl(c *gin.Context) {
	user, _ := currentUser(c)
	var body portfolioConsolidateRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	packageName := strings.TrimSpace(body.PackageName)
	if packageName == "" || len(packageName) > 512 || strings.ContainsAny(packageName, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_package_name", "package_name is required and must be at most 512 single-line characters")
		return
	}
	namespace := strings.TrimSpace(body.Namespace)
	if len(namespace) > 512 || strings.ContainsAny(namespace, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_namespace", "namespace must be at most 512 single-line characters")
		return
	}
	ecosystem := normalizeConsolidateEcosystem(body.Ecosystem)
	if !validConsolidateEcosystem(ecosystem) {
		fail(c, http.StatusBadRequest, "invalid_ecosystem", "ecosystem must be a supported package ecosystem")
		return
	}
	targetVersion := strings.TrimSpace(body.TargetVersion)
	if targetVersion == "" || len(targetVersion) > 256 || strings.ContainsAny(targetVersion, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_target_version", "target_version is required and must be at most 256 single-line characters")
		return
	}
	engineVersion := strings.TrimSpace(body.EngineVersion)
	if len(engineVersion) > 64 || strings.ContainsAny(engineVersion, "\x00\r\n") {
		fail(c, http.StatusBadRequest, "invalid_engine", "engine_version must be at most 64 single-line characters")
		return
	}
	if len(body.ProjectIDs) > 100 {
		fail(c, http.StatusBadRequest, "invalid_project_ids", "project_ids cannot exceed 100 entries")
		return
	}
	projectIDs := make([]uuid.UUID, 0, len(body.ProjectIDs))
	seenProjects := map[uuid.UUID]bool{}
	for _, rawID := range body.ProjectIDs {
		id, err := uuid.Parse(strings.TrimSpace(rawID))
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_ids", "project_ids must contain valid uuids")
			return
		}
		if !seenProjects[id] {
			seenProjects[id] = true
			projectIDs = append(projectIDs, id)
		}
	}

	ctx := c.Request.Context()
	candidates, truncated, err := s.Store.SprawlConsolidationCandidates(ctx, user.OrgID, store.SprawlConsolidationFilter{
		Ecosystem:     ecosystem,
		PackageName:   packageName,
		Namespace:     namespace,
		TargetVersion: targetVersion,
		ProjectIDs:    projectIDs,
		Limit:         100,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}

	results := make([]portfolioConsolidateResult, 0, len(candidates))
	queuedCount := 0
	skippedCount := 0
	for _, candidate := range candidates {
		result := portfolioConsolidateResult{
			ProjectID:    candidate.ProjectID,
			RepoFullName: candidate.RepoFullName,
			Status:       "skipped",
			FromVersions: candidate.Versions,
			SourcePaths:  candidate.SourcePaths,
			TargetPaths:  []string{},
		}
		if result.FromVersions == nil {
			result.FromVersions = []string{}
		}
		if result.SourcePaths == nil {
			result.SourcePaths = []string{}
		}
		allowed, permErr := s.projectAllowsPermission(ctx, user, candidate.ProjectID, "maintain")
		if permErr != nil {
			s.internalError(c, permErr)
			return
		}
		if !allowed {
			skippedCount++
			result.Reason = "requires maintain permission on project"
			results = append(results, result)
			continue
		}
		if _, err := s.Store.InFlightUpdateRequestForProject(ctx, user.OrgID, candidate.ProjectID); err == nil {
			skippedCount++
			result.Reason = "in-flight update request already exists"
			results = append(results, result)
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}
		if len(candidate.SourcePaths) == 0 {
			skippedCount++
			result.Reason = "no manifest source path was resolved for older versions"
			results = append(results, result)
			continue
		}
		patches := make([]updatecontract.TargetPatch, 0, len(candidate.SourcePaths))
		for _, sourcePath := range candidate.SourcePaths {
			patches = append(patches, updatecontract.TargetPatch{
				Ecosystem:     ecosystem,
				PackageName:   packageName,
				TargetVersion: targetVersion,
				SourcePath:    sourcePath,
			})
		}
		normalized, patchErr := updatecontract.NormalizeTargetPatches(patches)
		if patchErr != nil {
			skippedCount++
			result.Reason = patchErr.Error()
			results = append(results, result)
			continue
		}
		stored, _, enqueueErr := s.enqueueUpdatePlan(ctx, user.OrgID, candidate.ProjectID, updatePlanInput{
			EngineName:    updatecontract.EngineLockfileRegen,
			EngineVersion: engineVersion,
			TargetPatches: normalized,
			RequestedBy:   &user.ID,
		})
		if enqueueErr != nil {
			var planErr *updatePlanError
			if errors.As(enqueueErr, &planErr) {
				skippedCount++
				result.Reason = planErr.message
				results = append(results, result)
				continue
			}
			s.internalError(c, enqueueErr)
			return
		}
		queuedCount++
		id := stored.ID
		result.Status = "queued"
		result.Reason = "lockfile-regen security-fix update request queued"
		result.UpdateRequestID = &id
		if stored.TargetPaths != nil {
			result.TargetPaths = stored.TargetPaths
		}
		results = append(results, result)
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "update.portfolio_consolidate",
		fmt.Sprintf("%s/%s@%s queued=%d skipped=%d", ecosystem, packageName, targetVersion, queuedCount, skippedCount))
	c.JSON(http.StatusOK, gin.H{
		"package_name":   packageName,
		"namespace":      namespace,
		"ecosystem":      ecosystem,
		"target_version": targetVersion,
		"results":        results,
		"totals": gin.H{
			"matched": len(results),
			"queued":  queuedCount,
			"skipped": skippedCount,
		},
		"truncated": truncated,
	})
}
