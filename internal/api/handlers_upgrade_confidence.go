package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/upgradeconfidence"
)

// getUpgradeConfidence returns factual upgrade-confidence signals for one
// package upgrade: semver distance, target release age (from cache, with a
// bounded credential-free registry fetch on miss), and PR evidence from other
// tracked repositories. Facts only; unknown fields stay null/zero/empty.
func (s *Server) getUpgradeConfidence(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()

	ecosystem := strings.TrimSpace(c.Query("ecosystem"))
	packageName := strings.TrimSpace(c.Query("package_name"))
	fromVersion := strings.TrimSpace(c.Query("from_version"))
	toVersion := strings.TrimSpace(c.Query("to_version"))

	if ecosystem == "" || packageName == "" || fromVersion == "" || toVersion == "" {
		fail(c, http.StatusBadRequest, "invalid_request", "ecosystem, package_name, from_version and to_version are required query parameters")
		return
	}
	if len(ecosystem) > 64 || len(packageName) > 256 || len(fromVersion) > 128 || len(toVersion) > 128 {
		fail(c, http.StatusBadRequest, "invalid_request", "one or more parameters exceed their length limit")
		return
	}

	var excludeProjectID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("exclude_project_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_id", "exclude_project_id must be a uuid")
			return
		}
		excludeProjectID = &parsed
	}

	// Assemble facts from the database (semver distance is computed in-memory,
	// release age from cache, other-repository evidence from update/automation
	// records).
	facts, err := s.Store.UpgradeConfidenceFacts(ctx, user.OrgID, ecosystem, packageName, fromVersion, toVersion, excludeProjectID)
	if err != nil {
		s.internalError(c, err)
		return
	}

	// On a release-age cache miss, attempt one bounded registry fetch and cache
	// the result. Failure leaves ReleaseAge nil (honest unknown).
	if facts.ReleaseAge == nil && !egress.Offline() && (s.Cfg == nil || !s.Cfg.OfflineMode) {
		urls := upgradeconfidence.DefaultRegistryURLs()
		if s.Cfg != nil {
			urls = upgradeconfidence.RegistryURLs{
				NPM:       s.Cfg.NPMRegistryURL,
				PyPI:      s.Cfg.PyPIURL,
				Go:        s.Cfg.GoProxyURL,
				CratesIO:  s.Cfg.CratesIOURL,
				RubyGems:  s.Cfg.RubyGemsURL,
				Packagist: s.Cfg.PackagistURL,
				NuGet:     s.Cfg.NuGetURL,
				Pub:       s.Cfg.PubURL,
				Maven:     s.Cfg.MavenURL,
			}
		}
		fetcher := upgradeconfidence.NewRegistryFetcherWithURLs(urls)
		info := fetcher.FetchReleaseInfo(ctx, ecosystem, packageName, toVersion)
		if info.ReleasedAt != nil {
			if cacheErr := s.Store.CacheReleaseInfo(ctx, info); cacheErr == nil {
				facts.ReleaseAge = &info
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{"facts": facts})
}
