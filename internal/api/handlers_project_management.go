package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

func parseBoolQueryDefault(c *gin.Context, name string, fallback bool) (bool, bool) {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return fallback, true
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_query", fmt.Sprintf("%s must be a boolean", name))
		return false, false
	}
	return v, true
}

func validateProjectBranch(branch string) error {
	if branch == "" || len(branch) > 200 {
		return fmt.Errorf("default_branch must be between 1 and 200 characters")
	}
	if strings.ContainsAny(branch, " \t\r\n~^:?*[\\") || strings.Contains(branch, "..") || strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".lock") {
		return fmt.Errorf("default_branch contains invalid git ref characters")
	}
	return nil
}

func (s *Server) getProject(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	project, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"project": project})
}

func (s *Server) updateProject(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var body struct {
		Hidden        *bool   `json:"hidden"`
		Status        *string `json:"status"`
		DefaultBranch *string `json:"default_branch"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	if body.Hidden == nil && body.Status == nil && body.DefaultBranch == nil {
		fail(c, http.StatusBadRequest, "empty_patch", "provide at least one of hidden, status, or default_branch")
		return
	}
	if body.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*body.Status))
		if st != "active" && st != "disabled" {
			fail(c, http.StatusBadRequest, "invalid_status", "status must be active or disabled")
			return
		}
		body.Status = &st
	}
	if body.DefaultBranch != nil {
		branch := strings.TrimSpace(*body.DefaultBranch)
		if err := validateProjectBranch(branch); err != nil {
			fail(c, http.StatusBadRequest, "invalid_branch", err.Error())
			return
		}
		body.DefaultBranch = &branch
	}
	updated, err := s.Store.UpdateProject(c.Request.Context(), user.OrgID, projectID, user.ID, store.ProjectPatch{
		Hidden:        body.Hidden,
		Status:        body.Status,
		DefaultBranch: body.DefaultBranch,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	if body.Hidden != nil {
		action := "project.unhide"
		if *body.Hidden {
			action = "project.hide"
		}
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, action, projectID.String())
	}
	if body.Status != nil {
		action := "project.enable"
		if *body.Status == "disabled" {
			action = "project.disable"
		}
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, action, projectID.String())
	}
	if body.DefaultBranch != nil {
		s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "project.update", fmt.Sprintf("%s default_branch=%s", projectID, *body.DefaultBranch))
	}
	c.JSON(http.StatusOK, gin.H{"project": updated})
}

func (s *Server) deleteProject(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	blockResync, ok := parseBoolQueryDefault(c, "block_resync", true)
	if !ok {
		return
	}
	reason := strings.TrimSpace(c.Query("reason"))
	if len(reason) > 300 {
		reason = reason[:300]
	}
	excl, err := s.Store.DeleteProject(c.Request.Context(), user.OrgID, projectID, user.ID, blockResync, reason)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "project not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "project.delete", fmt.Sprintf("%s block_resync=%t", projectID, blockResync))
	c.JSON(http.StatusOK, gin.H{
		"deleted":    true,
		"project_id": projectID,
		"exclusion":  excl,
	})
}

func (s *Server) bulkManageProjects(c *gin.Context) {
	user, _ := currentUser(c)
	var body struct {
		ProjectIDs  []uuid.UUID `json:"project_ids"`
		Action      string      `json:"action"`
		BlockResync *bool       `json:"block_resync"`
		Reason      string      `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	if len(body.ProjectIDs) == 0 || len(body.ProjectIDs) > 200 {
		fail(c, http.StatusBadRequest, "invalid_project_ids", "project_ids must contain between 1 and 200 ids")
		return
	}
	action := strings.ToLower(strings.TrimSpace(body.Action))
	switch action {
	case "hide", "unhide", "disable", "enable", "delete":
	default:
		fail(c, http.StatusBadRequest, "invalid_action", "action must be hide, unhide, disable, enable, or delete")
		return
	}
	blockResync := true
	if body.BlockResync != nil {
		blockResync = *body.BlockResync
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) > 300 {
		reason = reason[:300]
	}

	ctx := c.Request.Context()
	seen := make(map[uuid.UUID]struct{}, len(body.ProjectIDs))
	affected := 0
	missing := 0
	exclusionsCreated := 0

	for _, id := range body.ProjectIDs {
		if id == uuid.Nil {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		switch action {
		case "hide", "unhide":
			hidden := action == "hide"
			if _, err := s.Store.UpdateProject(ctx, user.OrgID, id, user.ID, store.ProjectPatch{Hidden: &hidden}); errors.Is(err, store.ErrNotFound) {
				missing++
			} else if err != nil {
				s.internalError(c, err)
				return
			} else {
				affected++
			}
		case "disable", "enable":
			status := "active"
			if action == "disable" {
				status = "disabled"
			}
			if _, err := s.Store.UpdateProject(ctx, user.OrgID, id, user.ID, store.ProjectPatch{Status: &status}); errors.Is(err, store.ErrNotFound) {
				missing++
			} else if err != nil {
				s.internalError(c, err)
				return
			} else {
				affected++
			}
		case "delete":
			excl, err := s.Store.DeleteProject(ctx, user.OrgID, id, user.ID, blockResync, reason)
			if errors.Is(err, store.ErrNotFound) {
				missing++
			} else if err != nil {
				s.internalError(c, err)
				return
			} else {
				affected++
				if excl != nil {
					exclusionsCreated++
				}
			}
		}
	}

	s.Store.Audit(ctx, user.OrgID, &user.ID, "project.bulk_"+action, fmt.Sprintf("affected=%d missing=%d exclusions=%d", affected, missing, exclusionsCreated))
	c.JSON(http.StatusOK, gin.H{
		"action":             action,
		"affected":           affected,
		"missing":            missing,
		"exclusions_created": exclusionsCreated,
	})
}

func (s *Server) listProjectSyncExclusions(c *gin.Context) {
	user, _ := currentUser(c)
	exclusions, err := s.Store.ProjectSyncExclusions(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"exclusions": exclusions})
}

func (s *Server) createProjectSyncExclusion(c *gin.Context) {
	user, _ := currentUser(c)
	var body struct {
		ConnectionID   *uuid.UUID `json:"connection_id"`
		Provider       string     `json:"provider"`
		InstanceKey    string     `json:"instance_key"`
		ExternalRepoID string     `json:"external_repo_id"`
		RepoFullName   string     `json:"repo_full_name"`
		Reason         string     `json:"reason"`
		DeleteExisting bool       `json:"delete_existing"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	repoFullName := strings.TrimSpace(body.RepoFullName)
	if repoFullName == "" || len(repoFullName) > 255 || !strings.Contains(repoFullName, "/") {
		fail(c, http.StatusBadRequest, "invalid_repository", "repo_full_name must be non-empty owner/repo (max 255 chars)")
		return
	}
	providerName := strings.ToLower(strings.TrimSpace(body.Provider))
	if providerName == "" {
		providerName = "github"
	}
	instanceKey := strings.ToLower(strings.TrimSpace(body.InstanceKey))
	ctx := c.Request.Context()
	if body.ConnectionID != nil && *body.ConnectionID != uuid.Nil {
		conn, err := s.Store.ConnectionByID(ctx, user.OrgID, *body.ConnectionID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "connection not found")
				return
			}
			s.internalError(c, err)
			return
		}
		if body.Provider == "" && conn.Provider != "" {
			providerName = strings.ToLower(conn.Provider)
		}
		if instanceKey == "" {
			instanceKey = store.InstanceKeyForConnection(providerName, conn.BaseURL)
		}
	}
	if instanceKey == "" {
		instanceKey = store.InstanceKeyForConnection(providerName, "")
	}
	excl, deleted, err := s.Store.CreateProjectSyncExclusion(ctx, user.OrgID, user.ID, store.ProjectSyncExclusion{
		ConnectionID:   body.ConnectionID,
		Provider:       providerName,
		InstanceKey:    instanceKey,
		ExternalRepoID: strings.TrimSpace(body.ExternalRepoID),
		RepoFullName:   repoFullName,
		Reason:         strings.TrimSpace(body.Reason),
	}, body.DeleteExisting)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "project_exclusion.create", fmt.Sprintf("%s:%s deleted=%t", providerName, repoFullName, deleted))
	c.JSON(http.StatusCreated, gin.H{"exclusion": excl, "deleted_existing": deleted})
}

func (s *Server) deleteProjectSyncExclusion(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "exclusion id must be a uuid")
		return
	}
	resync, ok := parseBoolQueryDefault(c, "resync", false)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	excl, err := s.Store.DeleteProjectSyncExclusion(ctx, user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "exclusion not found")
			return
		}
		s.internalError(c, err)
		return
	}
	var syncJobID *uuid.UUID
	if resync && excl.ConnectionID != nil && *excl.ConnectionID != uuid.Nil {
		conn, cErr := s.Store.ConnectionByID(ctx, user.OrgID, *excl.ConnectionID)
		if cErr == nil && conn.Status != "disconnected" {
			if jobErr := s.enqueueSync(ctx, user.OrgID, conn.ID); jobErr == nil {
				if jobs, _, _, jErr := s.Store.JobsFiltered(ctx, user.OrgID, store.JobsFilter{Status: "queued", Type: "connection.sync", Limit: 10}); jErr == nil {
					for _, j := range jobs {
						if strings.Contains(string(j.Payload), conn.ID.String()) {
							jid := j.ID
							syncJobID = &jid
							break
						}
					}
				}
			}
		}
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "project_exclusion.delete", fmt.Sprintf("%s:%s resync=%t", excl.Provider, excl.RepoFullName, resync))
	c.JSON(http.StatusOK, gin.H{
		"deleted":     true,
		"id":          excl.ID,
		"sync_job_id": syncJobID,
	})
}

func (s *Server) updateConnection(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connection id must be a uuid")
		return
	}
	var body struct {
		SkipArchivedRepos *bool `json:"skip_archived_repos"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	if body.SkipArchivedRepos == nil {
		fail(c, http.StatusBadRequest, "empty_patch", "skip_archived_repos is required")
		return
	}
	conn, err := s.Store.UpdateConnectionSettings(c.Request.Context(), user.OrgID, id, *body.SkipArchivedRepos)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "connection.update", fmt.Sprintf("%s skip_archived_repos=%t", id, *body.SkipArchivedRepos))
	c.JSON(http.StatusOK, gin.H{"connection": conn})
}
