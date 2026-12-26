package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/store"
	"github.com/gin-gonic/gin"
)

type clusterWorkloadSyncItem struct {
	Namespace      string     `json:"namespace"`
	Workload       string     `json:"workload"`
	Kind           string     `json:"kind"`
	ImageReference string     `json:"image_reference"`
	Tag            string     `json:"tag"`
	Digest         string     `json:"digest"`
	Environment    string     `json:"environment"`
	Node           string     `json:"node"`
	Source         string     `json:"source"`
	ObservedAt     *time.Time `json:"observed_at"`
}

type clusterWorkloadSyncRequest struct {
	Cluster   string                    `json:"cluster"`
	Source    string                    `json:"source"`
	Prune     *bool                     `json:"prune"`
	Workloads []clusterWorkloadSyncItem `json:"workloads"`
}

func validClusterString(value string, max int, required bool) bool {
	if len(value) > max || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	return !required || value != ""
}

func (s *Server) syncClusterWorkloads(c *gin.Context) {
	user, _ := currentUser(c)
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2<<20)
	var body clusterWorkloadSyncRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid bounded json")
		return
	}
	cluster := strings.TrimSpace(body.Cluster)
	if !validClusterString(cluster, 128, true) {
		fail(c, http.StatusBadRequest, "invalid_cluster", "cluster is required and must be 1-128 single-line characters")
		return
	}
	defaultSource := strings.TrimSpace(body.Source)
	if defaultSource == "" {
		defaultSource = "kubernetes"
	}
	if !validClusterString(defaultSource, 128, true) {
		fail(c, http.StatusBadRequest, "invalid_source", "source must be 1-128 single-line characters")
		return
	}
	if len(body.Workloads) > store.MaxClusterWorkloads {
		fail(c, http.StatusBadRequest, "invalid_workloads", "workloads cannot exceed 500 entries")
		return
	}
	prune := true
	if body.Prune != nil {
		prune = *body.Prune
	}
	now := time.Now().UTC()
	inputs := make([]store.ClusterWorkloadInput, 0, len(body.Workloads))
	seenKeys := map[string]bool{}
	for i, raw := range body.Workloads {
		workload := strings.TrimSpace(raw.Workload)
		kind := strings.TrimSpace(raw.Kind)
		namespace := strings.TrimSpace(raw.Namespace)
		node := strings.TrimSpace(raw.Node)
		source := strings.TrimSpace(raw.Source)
		if source == "" {
			source = defaultSource
		}
		imageReference := strings.TrimSpace(raw.ImageReference)
		if !validClusterString(workload, 256, true) {
			fail(c, http.StatusBadRequest, "invalid_workload", fmt.Sprintf("workloads[%d].workload is required and must be 1-256 single-line characters", i))
			return
		}
		if !validClusterString(kind, 64, false) || !validClusterString(namespace, 128, false) || !validClusterString(node, 256, false) || !validClusterString(source, 128, true) {
			fail(c, http.StatusBadRequest, "invalid_workload", fmt.Sprintf("workloads[%d] contains an invalid bounded string", i))
			return
		}
		environment := strings.ToLower(strings.TrimSpace(raw.Environment))
		if environment == "" {
			environment = "unknown"
		}
		switch environment {
		case "production", "staging", "development", "unknown":
		default:
			fail(c, http.StatusBadRequest, "invalid_environment", fmt.Sprintf("workloads[%d].environment must be production, staging, development, or unknown", i))
			return
		}
		repository, tag, digest, err := store.ParseClusterWorkloadImage(imageReference, raw.Digest, raw.Tag)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_image_reference", fmt.Sprintf("workloads[%d]: %s", i, err.Error()))
			return
		}
		if !validClusterString(imageReference, 1024, true) {
			fail(c, http.StatusBadRequest, "invalid_image_reference", fmt.Sprintf("workloads[%d].image_reference must be 1-1024 single-line characters", i))
			return
		}
		key := namespace + "\x00" + workload + "\x00" + kind + "\x00" + imageReference
		if seenKeys[key] {
			fail(c, http.StatusBadRequest, "duplicate_workload", fmt.Sprintf("workloads[%d] duplicates another workload image in this snapshot", i))
			return
		}
		seenKeys[key] = true
		observedAt := now
		if raw.ObservedAt != nil && !raw.ObservedAt.IsZero() {
			observedAt = raw.ObservedAt.UTC()
		}
		inputs = append(inputs, store.ClusterWorkloadInput{
			Namespace:      namespace,
			Workload:       workload,
			Kind:           kind,
			ImageReference: imageReference,
			Repository:     repository,
			Tag:            tag,
			Digest:         digest,
			Environment:    environment,
			Node:           node,
			Source:         source,
			ObservedAt:     observedAt,
		})
	}
	result, err := s.Store.SyncClusterWorkloads(c.Request.Context(), user.OrgID, cluster, defaultSource, prune, inputs)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "deployments.cluster_sync", cluster)
	c.JSON(http.StatusOK, result)
}

func (s *Server) listClusterWorkloads(c *gin.Context) {
	user, _ := currentUser(c)
	cluster := strings.TrimSpace(c.Query("cluster"))
	if !validClusterString(cluster, 128, false) {
		fail(c, http.StatusBadRequest, "invalid_cluster", "cluster must be at most 128 single-line characters")
		return
	}
	environment := strings.ToLower(strings.TrimSpace(c.Query("environment")))
	switch environment {
	case "", "production", "staging", "development", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_environment", "environment must be production, staging, development, or unknown")
		return
	}
	limit, offset, ok := boundedPageParams(c, 100, 500)
	if !ok {
		return
	}
	rows, total, err := s.Store.ListClusterWorkloads(c.Request.Context(), user.OrgID, store.ClusterWorkloadFilter{
		Cluster:     cluster,
		Environment: environment,
		Limit:       limit,
		Offset:      offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if rows == nil {
		rows = []store.ClusterWorkloadRow{}
	}
	c.JSON(http.StatusOK, gin.H{
		"workloads": rows,
		"page":      gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
