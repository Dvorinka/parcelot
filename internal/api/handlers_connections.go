package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) syncConnection(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connection id must be a uuid")
		return
	}
	if _, err := s.Store.ConnectionByID(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	payload, _ := json.Marshal(map[string]string{"connection_id": id.String()})
	job, err := s.Store.EnqueueJob(c.Request.Context(), user.OrgID, nil, "connection.sync", payload, 50)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "connection.sync", id.String())
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func (s *Server) disconnectConnection(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "connection id must be a uuid")
		return
	}
	if err := s.Store.DisconnectConnection(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "connection not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "connection.disconnect", id.String())
	c.Status(http.StatusNoContent)
}

type connectionInventoryTarget struct {
	RepoFullName    string `json:"repo_full_name"`
	Branch          string `json:"branch"`
	TargetCommitSHA string `json:"target_commit_sha"`
}

type connectionSyncPayload struct {
	ConnectionID    string                     `json:"connection_id"`
	InventoryTarget *connectionInventoryTarget `json:"inventory_target,omitempty"`
}

type projectInventoryJobPayload struct {
	ProjectID       string `json:"project_id"`
	TargetCommitSHA string `json:"target_commit_sha"`
	Force           bool   `json:"force"`
}

// dispatchProjectInventoryJob decodes a project.inventory job payload and routes
// force=true to the force re-fetch runner; all other payloads use the default
// non-force runner.
func dispatchProjectInventoryJob(ctx context.Context, orgID uuid.UUID, raw []byte, regular func(context.Context, uuid.UUID, uuid.UUID, string) error, forced func(context.Context, uuid.UUID, uuid.UUID, string, bool) error) error {
	var payload projectInventoryJobPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}
	id, err := uuid.Parse(payload.ProjectID)
	if err != nil {
		return err
	}
	if payload.Force {
		return forced(ctx, orgID, id, payload.TargetCommitSHA, true)
	}
	return regular(ctx, orgID, id, payload.TargetCommitSHA)
}

// ExecuteJob executes the small internal job set implemented in the foundation.
func (s *Server) ExecuteJob(ctx context.Context, job store.Job) error {
	switch job.Type {
	case aiJobType:
		return s.performAIAnalysis(ctx, job)
	case "connection.sync":
		var payload connectionSyncPayload
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(payload.ConnectionID)
		if err != nil {
			return err
		}
		return s.performConnectionSync(ctx, job.OrgID, id, payload.InventoryTarget)
	case "project.inventory":
		return dispatchProjectInventoryJob(ctx, job.OrgID, job.Payload, s.performProjectInventory, s.performProjectInventoryForce)
	case "project.dependency.parse":
		return s.performDependencyParse(ctx, job)
	case quickScanJobType:
		var payload struct {
			ProjectID   string `json:"project_id"`
			RequestedBy string `json:"requested_by"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		id, err := uuid.Parse(payload.ProjectID)
		if err != nil {
			return err
		}
		requestedBy, _ := uuid.Parse(payload.RequestedBy)
		return s.performProjectQuickScan(ctx, job.OrgID, id, requestedBy, job.ID)
	case pushScanJobType:
		return s.performPushScan(ctx, job)
	case automationReconcileJobType:
		var payload struct {
			ProjectID string `json:"project_id"`
			ActorID   string `json:"actor_id"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		projectID, err := uuid.Parse(payload.ProjectID)
		if err != nil && job.ProjectID != nil {
			projectID = *job.ProjectID
		}
		if projectID == uuid.Nil {
			return errors.New("automation.reconcile payload missing project_id")
		}
		actorID, _ := uuid.Parse(payload.ActorID)
		s.reconcileProjectAutomationAfterScan(ctx, job.OrgID, projectID, actorID)
		return nil
	case "intelligence.sync":
		var payload struct {
			SourceKey string `json:"source_key"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		return s.performIntelligenceSync(ctx, job.OrgID, payload.SourceKey)
	case "github.webhook.process":
		var payload struct {
			DeliveryID string          `json:"delivery_id"`
			Event      string          `json:"event"`
			Payload    json.RawMessage `json:"payload"`
			AppID      string          `json:"app_id"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		return s.processWebhookPayload(ctx, job.OrgID, payload.DeliveryID, payload.Event, payload.Payload, payload.AppID)
	case "provider.webhook.process":
		var payload struct {
			DeliveryID   string          `json:"delivery_id"`
			Provider     string          `json:"provider"`
			ConnectionID string          `json:"connection_id"`
			Event        string          `json:"event"`
			Payload      json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			return err
		}
		return s.processProviderWebhookPayload(ctx, job.OrgID, payload.Provider, payload.ConnectionID, payload.DeliveryID, payload.Event, payload.Payload)
	case "notification.scan_event":
		return s.performScanNotificationEvent(ctx, job)
	case "notification.deliver":
		return s.performNotificationDelivery(ctx, job)
	case maintenanceCleanupJobType:
		var payload struct {
			IncludeRecentCompleted bool `json:"include_recent_completed"`
		}
		if len(job.Payload) > 0 && string(job.Payload) != "null" {
			if err := json.Unmarshal(job.Payload, &payload); err != nil {
				return err
			}
		}
		_, err := s.performMaintenanceCleanup(ctx, job.OrgID, payload.IncludeRecentCompleted)
		return err
	default:
		return fmt.Errorf("unknown job type %q", job.Type)
	}
}
func validateConnectionInventoryTarget(target *connectionInventoryTarget) error {
	if target == nil {
		return nil
	}
	target.TargetCommitSHA = strings.ToLower(target.TargetCommitSHA)
	if target.RepoFullName == "" || target.Branch == "" || !validGitCommitSHA(target.TargetCommitSHA) {
		return errors.New("connection sync inventory target is invalid")
	}
	return nil
}

func connectionInventoryTargetCommit(target *connectionInventoryTarget, project store.Project) string {
	if target == nil ||
		!strings.EqualFold(target.RepoFullName, project.RepoFullName) ||
		target.Branch != project.DefaultBranch {
		return ""
	}
	return target.TargetCommitSHA
}

func connectionProjectSlug(provider, instanceKey, repoFullName string) string {
	switch {
	case provider != "github":
		return slugify(provider + "-" + instanceKey + "-" + repoFullName)
	case instanceKey != "github.com":
		return slugify(instanceKey + "-" + repoFullName)
	default:
		return slugify(repoFullName)
	}
}

func (s *Server) performConnectionSync(ctx context.Context, orgID, connectionID uuid.UUID, inventoryTarget *connectionInventoryTarget) error {
	if err := validateConnectionInventoryTarget(inventoryTarget); err != nil {
		return err
	}
	connection, err := s.Store.ConnectionByID(ctx, orgID, connectionID)
	if err != nil {
		return err
	}
	client, err := s.providerClient(ctx, orgID, connection)
	if err != nil {
		_ = s.Store.SetConnectionState(ctx, connection.ID, "error", err.Error(), false)
		return err
	}
	repositories, err := client.ListInstallationRepositories(ctx)
	if err != nil {
		_ = s.Store.SetConnectionState(ctx, connection.ID, "error", err.Error(), false)
		return err
	}
	providerName := connection.Provider
	if providerName == "" {
		providerName = "github"
	}
	instanceKey := store.InstanceKeyForConnection(providerName, connection.BaseURL)
	excludedIDs, excludedNames, exErr := s.Store.ExcludedProjectKeysForOrg(ctx, orgID, providerName, instanceKey)
	if exErr != nil {
		return exErr
	}
	seen := make([]string, 0, len(repositories))
	projects := make([]store.Project, 0, len(repositories))
	for _, repository := range repositories {
		externalID := ""
		if repository.ID != 0 {
			externalID = strconv.FormatInt(repository.ID, 10)
		}
		if (externalID != "" && excludedIDs[externalID]) || excludedNames[strings.ToLower(strings.TrimSpace(repository.FullName))] {
			continue
		}
		if connection.SkipArchivedRepos && repository.Archived {
			exists, exCheckErr := s.Store.ProjectExistsForSync(ctx, orgID, providerName, instanceKey, externalID, repository.FullName)
			if exCheckErr != nil {
				return exCheckErr
			}
			if !exists {
				continue
			}
		}
		seen = append(seen, repository.FullName)
		branch := repository.DefaultBranch
		if branch == "" {
			branch = "main"
		}
		project, err := s.Store.UpsertProject(ctx, store.Project{
			OrgID:          orgID,
			ConnectionID:   &connection.ID,
			Slug:           connectionProjectSlug(providerName, instanceKey, repository.FullName),
			Name:           repository.Name,
			Provider:       providerName,
			InstanceKey:    instanceKey,
			ExternalRepoID: externalID,
			RepoFullName:   repository.FullName,
			RepoURL:        repository.HTMLURL,
			DefaultBranch:  branch,
			Private:        repository.Private,
			Archived:       repository.Archived,
			Status:         "active",
		})
		if err != nil {
			return err
		}
		if project.Status == "active" {
			projects = append(projects, project)
		}
	}
	// An empty listing can be a transient provider response, so only explicit
	// installation_repositories.removed webhooks retire projects in that case.
	if len(seen) > 0 {
		if err := s.Store.MarkMissingProjects(ctx, orgID, connection.ID, seen); err != nil {
			return err
		}
	}
	if err := s.Store.SetConnectionState(ctx, connection.ID, "connected", "", true); err != nil {
		return err
	}
	for _, project := range projects {
		if err := s.enqueueInventoryTarget(ctx, orgID, project.ID, connectionInventoryTargetCommit(inventoryTarget, project)); err != nil {
			s.Log.Warn("enqueue project inventory after repository sync",
				zap.String("project_id", project.ID.String()),
				zap.String("repository", project.RepoFullName),
				zap.Error(err))
			s.Store.Audit(ctx, orgID, nil, "project.inventory.enqueue_failed", project.ID.String())
		}
	}
	return nil
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(v string) string {
	v = strings.ToLower(strings.ReplaceAll(v, "/", "-"))
	v = strings.Trim(nonSlug.ReplaceAllString(v, "-"), "-")
	if v == "" {
		return "repository"
	}
	if len(v) > 80 {
		v = strings.Trim(v[:80], "-")
	}
	return v
}
