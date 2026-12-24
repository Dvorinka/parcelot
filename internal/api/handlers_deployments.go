package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/deployments"
	"github.com/dvorinka/parcelot/internal/store"
)

// extractProjectDeployments parses fetched compose/Kubernetes config blobs for
// a snapshot and replaces the project's deployment rows.
func (s *Server) extractProjectDeployments(ctx context.Context, orgID, projectID, snapshotID uuid.UUID) error {
	files, err := s.Store.SnapshotConfigFiles(ctx, orgID, snapshotID)
	if err != nil {
		return err
	}
	maxBytes := int64(s.Cfg.ManifestMaxBytes)
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	rows := []deployments.Deployment{}
	for _, file := range files {
		if int64(len(file.Content)) > maxBytes {
			continue
		}
		rows = append(rows, deployments.ParseConfig(file.Path, string(file.Content))...)
	}
	return s.Store.ReplaceProjectDeployments(ctx, orgID, projectID, rows)
}

func (s *Server) listDeployments(c *gin.Context) {
	user, _ := currentUser(c)
	environment := strings.ToLower(strings.TrimSpace(c.Query("environment")))
	switch environment {
	case "", "production", "staging", "development", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_environment", "environment must be production, staging, development, or unknown")
		return
	}
	var projectID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		projectID = &id
	}
	limit, offset, ok := boundedPageParams(c, 100, 500)
	if !ok {
		return
	}
	rows, total, err := s.Store.ListDeployments(c.Request.Context(), user.OrgID, environment, projectID, limit, offset)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if rows == nil {
		rows = []store.DeploymentRow{}
	}
	c.JSON(http.StatusOK, gin.H{
		"deployments": rows,
		"page":        gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
