package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// getWatchtower returns the per-tenant Watchtower threat brief: relevant
// advisory/KEV/EPSS deltas, explicit-identifier matched news, clearly marked
// unverified news, daily digests and a timeline.
func (s *Server) getWatchtower(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	days := 30
	if raw := strings.TrimSpace(c.Query("days")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 90 {
			fail(c, http.StatusBadRequest, "invalid_days", "days must be an integer between 1 and 90")
			return
		}
		days = parsed
	}
	brief, err := s.Store.WatchtowerBrief(c.Request.Context(), user.OrgID, projectID, days)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, brief)
}
