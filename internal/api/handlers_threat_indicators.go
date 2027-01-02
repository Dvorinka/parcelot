package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/threatioc"
)

func (s *Server) listThreatIndicatorFeeds(c *gin.Context) {
	user, _ := currentUser(c)
	rows, err := s.Store.ListThreatIndicatorFeeds(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"feeds": rows})
}

type upsertThreatFeedRequest struct {
	Name              string `json:"name"`
	SourceURL         string `json:"source_url"`
	License           string `json:"license"`
	Attribution       string `json:"attribution"`
	FreshnessSLOHours int    `json:"freshness_slo_hours"`
}

func (s *Server) upsertThreatIndicatorFeed(c *gin.Context) {
	user, _ := currentUser(c)
	var req upsertThreatFeedRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid feed payload")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.License) == "" {
		fail(c, http.StatusBadRequest, "missing_fields", "name and license are required")
		return
	}
	rec, err := s.Store.UpsertThreatIndicatorFeed(c.Request.Context(), store.ThreatIndicatorFeedRecord{
		OrgID: user.OrgID, Name: req.Name, SourceURL: req.SourceURL,
		License: req.License, Attribution: req.Attribution, FreshnessSLOHours: req.FreshnessSLOHours,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "threat_feed.upsert", rec.ID.String(), map[string]any{"name": rec.Name, "license": rec.License})
	c.JSON(http.StatusOK, gin.H{"feed": rec})
}

func (s *Server) deleteThreatIndicatorFeed(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "feed id must be a uuid")
		return
	}
	if err := s.Store.DeleteThreatIndicatorFeed(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "feed not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "threat_feed.delete", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) listThreatIndicators(c *gin.Context) {
	user, _ := currentUser(c)
	var feedID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("feed_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_feed_id", "feed_id must be a uuid")
			return
		}
		feedID = &id
	}
	limit := 200
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 5000 {
			limit = n
		}
	}
	rows, err := s.Store.ListThreatIndicators(c.Request.Context(), user.OrgID, feedID, c.Query("indicator_type"), limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"indicators": rows})
}

type upsertThreatIndicatorsRequest struct {
	FeedID     string `json:"feed_id"`
	Indicators []struct {
		IndicatorType string         `json:"indicator_type"`
		Value         string         `json:"value"`
		Confidence    string         `json:"confidence"`
		Severity      string         `json:"severity"`
		Description   string         `json:"description"`
		ExpiresAt     *time.Time     `json:"expires_at,omitempty"`
		Provenance    map[string]any `json:"provenance,omitempty"`
	} `json:"indicators"`
}

func (s *Server) upsertThreatIndicators(c *gin.Context) {
	user, _ := currentUser(c)
	var req upsertThreatIndicatorsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid indicators payload")
		return
	}
	feedID, err := uuid.Parse(strings.TrimSpace(req.FeedID))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_feed_id", "feed_id must be a uuid")
		return
	}
	if len(req.Indicators) == 0 || len(req.Indicators) > 5000 {
		fail(c, http.StatusBadRequest, "invalid_count", "indicators must contain 1..5000 entries")
		return
	}
	items := make([]store.ThreatIndicatorRecord, 0, len(req.Indicators))
	for _, raw := range req.Indicators {
		k := strings.ToLower(strings.TrimSpace(raw.IndicatorType))
		val := strings.ToLower(strings.TrimSpace(raw.Value))
		switch k {
		case "domain", "url", "ip", "sha256":
		default:
			fail(c, http.StatusBadRequest, "invalid_indicator_type", "indicator_type must be domain, url, ip, or sha256")
			return
		}
		if val == "" {
			fail(c, http.StatusBadRequest, "invalid_value", "indicator value is required")
			return
		}
		conf := strings.ToLower(strings.TrimSpace(raw.Confidence))
		if conf == "" {
			conf = "medium"
		}
		sev := strings.ToUpper(strings.TrimSpace(raw.Severity))
		if sev == "" {
			sev = "HIGH"
		}
		prov, _ := json.Marshal(raw.Provenance)
		items = append(items, store.ThreatIndicatorRecord{
			IndicatorType: k, Value: val, Confidence: conf, Severity: sev,
			Description: raw.Description, ExpiresAt: raw.ExpiresAt, Provenance: prov,
		})
	}
	count, err := s.Store.UpsertThreatIndicators(c.Request.Context(), user.OrgID, feedID, items)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "feed_not_found", "feed not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "threat_indicators.upsert", feedID.String(), map[string]any{"count": count})
	c.JSON(http.StatusOK, gin.H{"upserted": count})
}

type scanThreatIndicatorsRequest struct {
	Indicators []threatioc.ExtractedIndicator `json:"indicators,omitempty"`
	Files      map[string]string              `json:"files,omitempty"`
}

func (s *Server) scanProjectThreatIndicators(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	var req scanThreatIndicatorsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_body", "invalid scan payload")
		return
	}
	extracted := req.Indicators
	if len(req.Files) > 0 {
		fileBytes := make(map[string][]byte, len(req.Files))
		for p, content := range req.Files {
			if len(fileBytes) >= 200 {
				break
			}
			fileBytes[p] = []byte(content)
		}
		extracted = append(extracted, threatioc.ExtractIndicators(fileBytes)...)
	}
	ctx := c.Request.Context()
	entries, err := s.Store.LoadThreatIndicatorEntries(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	matches := threatioc.Match(extracted, entries, time.Now().UTC())
	saved, err := s.Store.RecordThreatIndicatorMatches(ctx, user.OrgID, projectID, matches)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "threat_indicators.scanned", projectID.String(), map[string]any{
		"extracted": len(extracted), "matches": len(saved),
	})
	c.JSON(http.StatusOK, gin.H{"extracted_count": len(extracted), "matches": saved})
}

func (s *Server) listThreatIndicatorMatches(c *gin.Context) {
	user, _ := currentUser(c)
	var projectID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		projectID = &id
	}
	var stale *bool
	if raw := strings.TrimSpace(c.Query("stale")); raw != "" {
		v := strings.EqualFold(raw, "true") || raw == "1"
		stale = &v
	}
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	rows, err := s.Store.ListThreatIndicatorMatches(c.Request.Context(), user.OrgID, projectID, c.Query("indicator_type"), stale, limit)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"matches": rows})
}
