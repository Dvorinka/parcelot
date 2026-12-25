package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

const maxBoardPlanItems = 50

func cleanBoardPlanString(raw string, max int) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || len(value) > max || strings.ContainsAny(value, "\x00\r\n") {
		return "", false
	}
	return value, true
}

func normalizeBoardPlanItems(items []store.BoardPlanItem) ([]store.BoardPlanItem, string, bool) {
	if len(items) > maxBoardPlanItems {
		return nil, "board plan cannot exceed 50 items", false
	}
	seenKeys := map[string]bool{}
	clean := make([]store.BoardPlanItem, 0, len(items))
	for i, raw := range items {
		key, ok := cleanBoardPlanString(raw.Key, 256)
		if !ok {
			return nil, "items[" + strconv.Itoa(i) + "].key is required and must be 1-256 single-line characters", false
		}
		if seenKeys[key] {
			return nil, "items[" + strconv.Itoa(i) + "].key duplicates another plan item", false
		}
		seenKeys[key] = true
		if raw.ProjectID == uuid.Nil {
			return nil, "items[" + strconv.Itoa(i) + "].project_id is required", false
		}
		packageName, ok := cleanBoardPlanString(raw.PackageName, 256)
		if !ok {
			return nil, "items[" + strconv.Itoa(i) + "].package_name is required and must be 1-256 single-line characters", false
		}
		packageVersion, ok := cleanBoardPlanString(raw.PackageVersion, 256)
		if !ok {
			return nil, "items[" + strconv.Itoa(i) + "].package_version is required and must be 1-256 single-line characters", false
		}
		ecosystem, ok := cleanBoardPlanString(raw.Ecosystem, 64)
		if !ok {
			return nil, "items[" + strconv.Itoa(i) + "].ecosystem is required and must be 1-64 single-line characters", false
		}
		sourcePath, ok := cleanBoardPlanString(raw.SourcePath, 1024)
		if !ok {
			return nil, "items[" + strconv.Itoa(i) + "].source_path is required and must be 1-1024 single-line characters", false
		}
		suggestedVersion, ok := cleanBoardPlanString(raw.SuggestedVersion, 256)
		if !ok {
			return nil, "items[" + strconv.Itoa(i) + "].suggested_version is required and must be 1-256 single-line characters", false
		}
		targetRoute := strings.TrimSpace(raw.TargetRoute)
		if len(targetRoute) > 256 || strings.ContainsAny(targetRoute, "\x00\r\n") {
			return nil, "items[" + strconv.Itoa(i) + "].target_route must be at most 256 single-line characters", false
		}
		if len(raw.VulnerabilityIDs) == 0 || len(raw.VulnerabilityIDs) > 200 {
			return nil, "items[" + strconv.Itoa(i) + "].vulnerability_ids requires 1-200 identifiers", false
		}
		vulnIDs := make([]string, 0, len(raw.VulnerabilityIDs))
		for _, rawID := range raw.VulnerabilityIDs {
			id, ok := cleanBoardPlanString(rawID, 256)
			if !ok {
				return nil, "items[" + strconv.Itoa(i) + "].vulnerability_ids contains an empty or invalid identifier", false
			}
			vulnIDs = append(vulnIDs, id)
		}
		clean = append(clean, store.BoardPlanItem{
			Key:              key,
			ProjectID:        raw.ProjectID,
			PackageName:      packageName,
			PackageVersion:   packageVersion,
			Ecosystem:        strings.ToLower(ecosystem),
			SourcePath:       sourcePath,
			SuggestedVersion: suggestedVersion,
			VulnerabilityIDs: vulnIDs,
			TargetRoute:      targetRoute,
		})
	}
	return clean, "", true
}

func (s *Server) getBoardPlan(c *gin.Context) {
	user, _ := currentUser(c)
	plan, err := s.Store.BoardPlan(c.Request.Context(), user.OrgID, user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": plan.Items})
}

func (s *Server) putBoardPlan(c *gin.Context) {
	user, _ := currentUser(c)
	var body struct {
		Items json.RawMessage `json:"items"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid json")
		return
	}
	trimmed := bytes.TrimSpace(body.Items)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		fail(c, http.StatusBadRequest, "invalid_items", "items array is required")
		return
	}
	var rawItems []store.BoardPlanItem
	if err := json.Unmarshal(body.Items, &rawItems); err != nil {
		fail(c, http.StatusBadRequest, "invalid_items", "items must be an array of board plan items")
		return
	}
	if rawItems == nil {
		fail(c, http.StatusBadRequest, "invalid_items", "items must be an array of board plan items")
		return
	}
	items, message, ok := normalizeBoardPlanItems(rawItems)
	if !ok {
		fail(c, http.StatusBadRequest, "invalid_plan", message)
		return
	}
	ctx := c.Request.Context()
	checkedProjects := map[uuid.UUID]bool{}
	for _, item := range items {
		if checkedProjects[item.ProjectID] {
			continue
		}
		if _, err := s.Store.ProjectByID(ctx, user.OrgID, item.ProjectID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "project not found")
				return
			}
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, item.ProjectID, "read") {
			return
		}
		checkedProjects[item.ProjectID] = true
	}
	stored, err := s.Store.PutBoardPlan(ctx, user.OrgID, user.ID, items)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": stored.Items})
}

func (s *Server) deleteBoardPlan(c *gin.Context) {
	user, _ := currentUser(c)
	if err := s.Store.DeleteBoardPlan(c.Request.Context(), user.OrgID, user.ID); err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": []store.BoardPlanItem{}})
}
