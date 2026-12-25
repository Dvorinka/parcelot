package api

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/reports"
	"github.com/dvorinka/parcelot/internal/store"
)

func parseAuditTime(c *gin.Context, key string) (*time.Time, bool) {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return nil, true
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_param", key+" must be an RFC3339 timestamp")
		return nil, false
	}
	return &parsed, true
}

func auditCSV(events []store.AuditEvent) ([]byte, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	header := []string{"id", "created_at", "action", "subject", "actor_email", "actor_name", "user_id", "metadata"}
	if err := writer.Write(header); err != nil {
		return nil, err
	}
	for _, event := range events {
		userID := ""
		if event.UserID != nil {
			userID = event.UserID.String()
		}
		row := []string{
			event.ID.String(),
			event.CreatedAt.UTC().Format(time.RFC3339),
			reports.NeutralizeCSVCell(event.Action),
			reports.NeutralizeCSVCell(event.Subject),
			reports.NeutralizeCSVCell(event.ActorEmail),
			reports.NeutralizeCSVCell(event.ActorName),
			userID,
			reports.NeutralizeCSVCell(string(event.Metadata)),
		}
		if err := writer.Write(row); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *Server) listAuditEvents(c *gin.Context) {
	user, _ := currentUser(c)
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "json")))
	if format != "json" && format != "csv" {
		fail(c, http.StatusBadRequest, "invalid_format", "format must be json or csv")
		return
	}
	limit, offset, ok := boundedPageParams(c, 100, 500)
	if !ok {
		return
	}
	var userID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("user_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_user_id", "user_id must be a uuid")
			return
		}
		userID = &parsed
	}
	since, ok := parseAuditTime(c, "since")
	if !ok {
		return
	}
	until, ok := parseAuditTime(c, "until")
	if !ok {
		return
	}
	filter := store.AuditFilter{
		Action:  strings.TrimSpace(c.Query("action")),
		UserID:  userID,
		Subject: strings.TrimSpace(c.Query("subject")),
		Query:   strings.TrimSpace(c.Query("q")),
		Since:   since,
		Until:   until,
		Limit:   limit,
		Offset:  offset,
	}
	events, total, err := s.Store.AuditEvents(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if format == "csv" {
		encoded, err := auditCSV(events)
		if err != nil {
			s.internalError(c, err)
			return
		}
		c.Header("Content-Disposition", "attachment; filename="+strconv.Quote("parcelot-audit-events.csv"))
		c.Header("Cache-Control", "private, no-store")
		c.Data(http.StatusOK, "text/csv; charset=utf-8", encoded)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"page":   gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
