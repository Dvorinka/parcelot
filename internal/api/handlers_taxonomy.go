package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/taxonomy"
)

// lookupCWETaxonomy exposes the embedded, offline CWE reference pack and its
// provenance. It performs no network I/O and returns bounded results.
func (s *Server) lookupCWETaxonomy(c *gin.Context) {
	limit := 50
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 200")
			return
		}
		limit = parsed
	}
	entries := taxonomy.Lookup(c.Query("q"), limit)
	c.JSON(http.StatusOK, gin.H{
		"entries": entries,
		"count":   len(entries),
		"total":   taxonomy.Count(),
		"sources": taxonomy.Sources(),
	})
}
