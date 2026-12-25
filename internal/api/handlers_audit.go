package api

import (
	"net/http"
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
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_param", key+" must be an RFC3339 timestamp")
		return nil, false
	}
	return &t, true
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
	events, total, err := s.Store.AuditEvents(c.Request.Context(), user.OrgID, store.AuditFilter{
		Action:  strings.TrimSpace(c.Query("action")),
		UserID:  userID,
		Subject: strings.TrimSpace(c.Query("subject")),
		Query:   strings.TrimSpace(c.Query("q")),
		Since:   since,
		Until:   until,
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	if format == "csv" {
		streamCSV(c, "parcelot-audit-events.csv", []string{"id", "created_at", "action", "subject", "actor_email", "actor_name", "user_id", "metadata"}, func(w csvRowWriter) error {
			for _, e := range events {
				uid := ""
				if e.UserID != nil {
					uid = e.UserID.String()
				}
				if err := w.Write([]string{
					e.ID.String(),
					e.CreatedAt.UTC().Format(time.RFC3339),
					reports.NeutralizeCSVCell(e.Action),
					reports.NeutralizeCSVCell(e.Subject),
					reports.NeutralizeCSVCell(e.ActorEmail),
					reports.NeutralizeCSVCell(e.ActorName),
					uid,
					reports.NeutralizeCSVCell(string(e.Metadata)),
				}); err != nil {
					return err
				}
			}
			return nil
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"page":   gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
