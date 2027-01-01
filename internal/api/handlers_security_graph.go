package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/secgraph"
	"github.com/dvorinka/parcelot/internal/store"
)

func parseSecurityGraphFilter(c *gin.Context, fixedProject *uuid.UUID) (store.SecurityGraphFilter, bool) {
	f := store.SecurityGraphFilter{
		ProjectID:      fixedProject,
		Severity:       c.Query("severity"),
		ReachableOnly:  strings.EqualFold(c.Query("reachable_only"), "true") || c.Query("reachable_only") == "1",
		ProductionOnly: strings.EqualFold(c.Query("production_only"), "true") || c.Query("production_only") == "1",
		KEVOnly:        strings.EqualFold(c.Query("kev_only"), "true") || c.Query("kev_only") == "1",
		Owner:          c.Query("owner"),
		Limit:          50,
	}
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			fail(c, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 200")
			return f, false
		}
		f.Limit = n
	}
	if fixedProject == nil {
		if raw := strings.TrimSpace(c.Query("project_id")); raw != "" {
			id, err := uuid.Parse(raw)
			if err != nil {
				fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
				return f, false
			}
			f.ProjectID = &id
		}
	}
	return f, true
}

func writeSecurityGraph(c *gin.Context, g secgraph.Graph) {
	if strings.EqualFold(strings.TrimSpace(c.Query("format")), "dot") {
		c.Data(http.StatusOK, "text/vnd.graphviz; charset=utf-8", []byte(secgraph.FormatDOT(g)))
		return
	}
	writeJSONETag(c, g)
}

func (s *Server) getSecurityGraph(c *gin.Context) {
	user, _ := currentUser(c)
	f, ok := parseSecurityGraphFilter(c, nil)
	if !ok {
		return
	}
	g, err := s.Store.QuerySecurityGraph(c.Request.Context(), user.OrgID, f)
	if err != nil {
		s.internalError(c, err)
		return
	}
	writeSecurityGraph(c, g)
}

func (s *Server) getProjectSecurityGraph(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	f, ok := parseSecurityGraphFilter(c, &projectID)
	if !ok {
		return
	}
	g, err := s.Store.QuerySecurityGraph(c.Request.Context(), user.OrgID, f)
	if err != nil {
		s.internalError(c, err)
		return
	}
	writeSecurityGraph(c, g)
}
