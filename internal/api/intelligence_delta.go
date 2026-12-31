package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/store"
)

const (
	intelligenceDeltaSLO         = 5 * time.Second
	maxDeltaEventsPerTypePerSync = 200
)

func truncateDeltaError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToValidUTF8(err.Error(), "")
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}

func (s *Server) insertDeltaEvents(ctx context.Context, orgID uuid.UUID, source store.IntelligenceSource, events []store.IntelligenceDeltaEventInput) int {
	if len(events) == 0 {
		return 0
	}
	if err := s.Store.InsertIntelligenceDeltaEvents(ctx, orgID, source.ID, source.Key, events); err != nil {
		s.Log.Warn("record intelligence delta events failed", zap.String("source", source.Key), zap.Error(err))
		return 0
	}
	for _, ev := range events {
		s.Metrics.RecordIntelligenceDeltaEvent(ev.EventType)
	}
	return len(events)
}

func (s *Server) recordIntelligenceDeltaRun(ctx context.Context, orgID uuid.UUID, source store.IntelligenceSource, run store.IntelligenceDeltaRun) {
	run.OrgID = orgID
	run.SourceID = &source.ID
	run.SourceKey = source.Key
	if len(run.Detail) == 0 {
		run.Detail = json.RawMessage(`{}`)
	}
	if err := s.Store.RecordIntelligenceDeltaRun(ctx, run); err != nil {
		s.Log.Warn("record intelligence delta run failed", zap.String("source", source.Key), zap.Error(err))
	}
	s.Metrics.RecordIntelligenceDeltaRun(run.Result, time.Duration(run.DurationMS)*time.Millisecond, run.AffectedProjects)
}

func (s *Server) recordDebouncedIntelligenceDelta(ctx context.Context, orgID uuid.UUID, source store.IntelligenceSource, started time.Time, reason string) {
	duration := int(time.Since(started).Milliseconds())
	events := []store.IntelligenceDeltaEventInput{{
		SourceKey: source.Key, EventType: "feed.unchanged", SubjectKey: source.Key,
		Payload: map[string]any{"reason": reason, "result": "debounced"},
	}}
	emitted := s.insertDeltaEvents(ctx, orgID, source, events)
	s.recordIntelligenceDeltaRun(ctx, orgID, source, store.IntelligenceDeltaRun{
		Result: "debounced", DurationMS: duration, EventsEmitted: emitted,
		Detail: json.RawMessage(`{"reason":"unchanged_raw_sha256","debounced":true}`),
	})
}

func (s *Server) recordFailedIntelligenceDelta(ctx context.Context, orgID uuid.UUID, source store.IntelligenceSource, started time.Time, syncErr error) {
	duration := int(time.Since(started).Milliseconds())
	events := []store.IntelligenceDeltaEventInput{{
		SourceKey: source.Key, EventType: "feed.failed", SubjectKey: source.Key,
		Payload: map[string]any{"error": truncateDeltaError(syncErr)},
	}}
	emitted := s.insertDeltaEvents(ctx, orgID, source, events)
	detail, _ := json.Marshal(map[string]any{"error": truncateDeltaError(syncErr)})
	s.recordIntelligenceDeltaRun(ctx, orgID, source, store.IntelligenceDeltaRun{
		Result: "failed", DurationMS: duration, EventsEmitted: emitted, Detail: detail,
	})
}

func deltaEventPayload(sourceKey string, total int, extra map[string]any) map[string]any {
	payload := map[string]any{"source_key": sourceKey, "total_ids": total}
	if total > maxDeltaEventsPerTypePerSync {
		payload["truncated"] = true
	}
	for k, v := range extra {
		payload[k] = v
	}
	return payload
}

func (s *Server) reconcileIntelligenceDelta(ctx context.Context, orgID uuid.UUID, source store.IntelligenceSource, delta store.IntelligenceDeltaResult, started time.Time) error {
	events := make([]store.IntelligenceDeltaEventInput, 0, 16)
	addAdvisoryEvents := func(eventType string, ids []string) {
		limit := len(ids)
		if limit > maxDeltaEventsPerTypePerSync {
			limit = maxDeltaEventsPerTypePerSync
		}
		payload := deltaEventPayload(source.Key, len(ids), nil)
		for _, id := range ids[:limit] {
			events = append(events, store.IntelligenceDeltaEventInput{
				SourceKey: source.Key, EventType: eventType, SubjectKey: id, ExternalID: id, Payload: payload,
			})
		}
	}
	addAdvisoryEvents("advisory.added", delta.Added)
	addAdvisoryEvents("advisory.changed", delta.Changed)
	addAdvisoryEvents("advisory.removed", delta.Removed)
	addAdvisoryEvents("kev.changed", delta.KEVChanged)
	addAdvisoryEvents("epss.changed", delta.EPSSChanged)
	events = append(events, store.IntelligenceDeltaEventInput{
		SourceKey: source.Key, EventType: "feed.synced", SubjectKey: source.Key,
		Payload: deltaEventPayload(source.Key, delta.ChangeCount, map[string]any{
			"added": len(delta.Added), "changed": len(delta.Changed), "removed": len(delta.Removed),
		}),
	})

	affected := delta.AffectedProjectIDs
	before := map[uuid.UUID]int{}
	if delta.HasChanges() && len(affected) > 0 {
		var err error
		before, err = s.Store.SourceMatchCounts(ctx, orgID, source.ID, affected)
		if err != nil {
			return err
		}
		if err := s.Store.RebuildIntelligenceMatchesForSourceProjects(ctx, orgID, source.ID, affected); err != nil {
			return err
		}
	}
	after := map[uuid.UUID]int{}
	if delta.HasChanges() && len(affected) > 0 {
		var err error
		after, err = s.Store.SourceMatchCounts(ctx, orgID, source.ID, affected)
		if err != nil {
			return err
		}
	}
	for _, projectID := range affected {
		project := projectID
		beforeCount, afterCount := before[projectID], after[projectID]
		eventType := "match.changed"
		if afterCount > beforeCount {
			eventType = "match.added"
		} else if afterCount < beforeCount {
			eventType = "match.removed"
		}
		events = append(events, store.IntelligenceDeltaEventInput{
			SourceKey: source.Key, EventType: eventType,
			SubjectKey: source.Key + ":" + projectID.String(), ProjectID: &project,
			Payload: map[string]any{
				"source_key": source.Key, "project_id": projectID.String(),
				"matches_before": beforeCount, "matches_after": afterCount,
				"matches_delta": afterCount - beforeCount, "changed_items": delta.ChangeCount,
			},
		})
	}
	emitted := s.insertDeltaEvents(ctx, orgID, source, events)
	duration := int(time.Since(started).Milliseconds())
	detail, _ := json.Marshal(map[string]any{
		"added": len(delta.Added), "changed": len(delta.Changed), "removed": len(delta.Removed),
		"kev_changed": len(delta.KEVChanged), "epss_changed": len(delta.EPSSChanged),
		"slo_ms": int(intelligenceDeltaSLO.Milliseconds()), "slo_met": time.Since(started) <= intelligenceDeltaSLO,
	})
	s.recordIntelligenceDeltaRun(ctx, orgID, source, store.IntelligenceDeltaRun{
		Result: "applied", ChangedItems: delta.ChangeCount, AffectedProjects: len(affected),
		EventsEmitted: emitted, DurationMS: duration, Detail: detail,
	})
	return nil
}

func (s *Server) listIntelligenceDelta(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 100, 200)
	if !ok {
		return
	}
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	eventType := strings.ToLower(strings.TrimSpace(c.Query("event_type")))
	if eventType != "" {
		switch eventType {
		case "advisory.added", "advisory.changed", "advisory.removed", "kev.changed", "epss.changed",
			"feed.synced", "feed.unchanged", "feed.failed", "match.added", "match.removed", "match.changed":
		default:
			fail(c, http.StatusBadRequest, "invalid_event_type", "unknown intelligence delta event_type")
			return
		}
	}
	events, total, err := s.Store.IntelligenceDeltaEvents(c.Request.Context(), user.OrgID, store.IntelligenceDeltaEventFilter{
		SourceKey: c.Query("source"), EventType: eventType, ProjectID: projectID,
		ExternalID: c.Query("external_id"), Limit: limit, Offset: offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	runs, err := s.Store.IntelligenceDeltaRuns(c.Request.Context(), user.OrgID, 20)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"runs":   runs,
		"page":   gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
