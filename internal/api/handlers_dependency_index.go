package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/store"
)

func (s *Server) parseDependencyIndexFilter(c *gin.Context, user store.User) (store.DependencyIndexFilter, bool) {
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return store.DependencyIndexFilter{}, false
	}
	limit, offset, ok := boundedPageParams(c, 50, 200)
	if !ok {
		return store.DependencyIndexFilter{}, false
	}
	vulnOnly, ok := parseBoolQuery(c, "vulnerable_only")
	if !ok {
		return store.DependencyIndexFilter{}, false
	}
	kevOnly, ok := parseBoolQuery(c, "kev_only")
	if !ok {
		return store.DependencyIndexFilter{}, false
	}
	relationship := strings.ToLower(strings.TrimSpace(c.Query("relationship")))
	switch relationship {
	case "", "direct", "transitive", "unknown":
	default:
		fail(c, http.StatusBadRequest, "invalid_relationship", "relationship must be direct, transitive, or unknown")
		return store.DependencyIndexFilter{}, false
	}
	sortBy := strings.ToLower(strings.TrimSpace(c.Query("sort")))
	switch sortBy {
	case "", "projects", "vulns", "occurrences", "name":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be projects, vulns, occurrences, or name")
		return store.DependencyIndexFilter{}, false
	}
	return store.DependencyIndexFilter{
		Ecosystem:      c.Query("ecosystem"),
		ProjectID:      projectID,
		Relationship:   relationship,
		Query:          c.Query("q"),
		VulnerableOnly: vulnOnly,
		KEVOnly:        kevOnly,
		Sort:           sortBy,
		Limit:          limit,
		Offset:         offset,
	}, true
}

func (s *Server) dependencyIndex(c *gin.Context) {
	user, _ := currentUser(c)
	filter, ok := s.parseDependencyIndexFilter(c, user)
	if !ok {
		return
	}
	entries, summary, total, err := s.Store.DependencyIndexFiltered(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_dependency_index_query", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"entries": entries,
		"summary": summary,
		"page":    gin.H{"limit": filter.Limit, "offset": filter.Offset, "total": total},
	})
}

func (s *Server) dependencyPackages(c *gin.Context) {
	user, _ := currentUser(c)
	filter, ok := s.parseDependencyIndexFilter(c, user)
	if !ok {
		return
	}
	sprawlOnly, ok := parseBoolQuery(c, "sprawl_only")
	if !ok {
		return
	}
	filter.SprawlOnly = sprawlOnly
	packages, summary, total, err := s.Store.DependencyPackagesFiltered(c.Request.Context(), user.OrgID, filter)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_dependency_index_query", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"packages": packages,
		"summary":  summary,
		"page":     gin.H{"limit": filter.Limit, "offset": filter.Offset, "total": total},
	})
}
