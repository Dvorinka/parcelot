package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	maxCustomNewsFeeds = 24
	newsFeedNameMax    = 120
	newsFeedURLMax     = 2048
)

// IntelligenceNewsFeedView unifies organization-managed and environment-
// configured news feeds with their local mirror synchronization state.
type IntelligenceNewsFeedView struct {
	ID               *uuid.UUID `json:"id,omitempty"`
	Key              string     `json:"key"`
	Name             string     `json:"name"`
	FeedURL          string     `json:"feed_url"`
	SiteURL          string     `json:"site_url"`
	Enabled          bool       `json:"enabled"`
	Origin           string     `json:"origin"`
	Editable         bool       `json:"editable"`
	CreatedBy        *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt        *time.Time `json:"created_at,omitempty"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
	Status           string     `json:"status"`
	ItemCount        int        `json:"item_count"`
	MatchedFindings  int        `json:"matched_findings"`
	MatchedProjects  int        `json:"matched_projects"`
	LastError        string     `json:"last_error"`
	LastStartedAt    *time.Time `json:"last_started_at"`
	LastFinishedAt   *time.Time `json:"last_finished_at"`
	LastSucceededAt  *time.Time `json:"last_succeeded_at"`
	Stale            bool       `json:"stale"`
	UpstreamRevision string     `json:"upstream_revision"`
}

type newsPresetView struct {
	intel.NewsPreset
	Added   bool   `json:"added"`
	AddedBy string `json:"added_by,omitempty"`
}

type newsPresetSkip struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

func newsFeedHost(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func newsFeedSourceDefinition(key, name, feedURL string) intel.SourceDefinition {
	return intel.SourceDefinition{
		Key: key, Name: "Security news / " + name, UpstreamURL: feedURL,
		License: "Publisher terms apply", Attribution: newsFeedHost(feedURL),
		RedistributionClass: "restricted_review", Transformer: "parcelot-intel-news", NormalizationVersion: 1,
		Owner: "Publisher / operator-configured feed", FreshnessSLOHours: 24,
	}
}

func (s *Server) newsFeedDefinitionSource(def intel.SourceDefinition) store.IntelligenceSource {
	return store.IntelligenceSource{
		Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: def.License,
		Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
		Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
	}
}

func (s *Server) newsFeedEnvDefinitions() map[string]intel.SourceDefinition {
	out := map[string]intel.SourceDefinition{}
	if s.Cfg == nil {
		return out
	}
	for _, def := range s.Cfg.IntelNewsFeeds {
		out[def.Key] = def
	}
	return out
}

func (s *Server) newsFeedEnvURL(url string) (intel.SourceDefinition, bool) {
	for _, def := range s.newsFeedEnvDefinitions() {
		if def.UpstreamURL == url {
			return def, true
		}
	}
	return intel.SourceDefinition{}, false
}

func (s *Server) queueNewsFeedSync(ctx context.Context, orgID uuid.UUID, key string) (store.Job, error) {
	if err := s.Store.MarkIntelligenceSourceQueued(ctx, orgID, key); err != nil {
		return store.Job{}, err
	}
	payload, _ := json.Marshal(map[string]string{"source_key": key})
	return s.Store.EnqueueJob(ctx, orgID, nil, "intelligence.sync", payload, 40)
}

func (s *Server) newsFeedSyncState(key string, src *store.IntelligenceSource, lastSuccess *time.Time) (status string, itemCount, matchedFindings, matchedProjects int, lastError string, lastStartedAt, lastFinishedAt, lastSucceededAt *time.Time, stale bool, revision string) {
	status = "idle"
	if src != nil {
		status = src.Status
		itemCount = src.ItemCount
		matchedFindings = src.MatchedFindings
		matchedProjects = src.MatchedProjects
		lastError = src.LastError
		lastStartedAt = src.LastStartedAt
		lastFinishedAt = src.LastFinishedAt
		revision = src.UpstreamRevision
	}
	if lastSuccess != nil {
		t := lastSuccess.UTC()
		lastSucceededAt = &t
	} else if src != nil && src.Status == "succeeded" && src.LastFinishedAt != nil {
		t := src.LastFinishedAt.UTC()
		lastSucceededAt = &t
	}
	stale = lastSucceededAt == nil || time.Since(*lastSucceededAt) > intelNewsFreshnessWindow
	return
}

func (s *Server) buildNewsFeedView(feed *store.IntelligenceNewsFeed, def intel.SourceDefinition, src *store.IntelligenceSource, lastSuccess *time.Time) IntelligenceNewsFeedView {
	view := IntelligenceNewsFeedView{
		Key: def.Key, Name: def.Name, FeedURL: def.UpstreamURL, SiteURL: "", Enabled: true,
		Origin: "environment", Editable: false,
	}
	if feed != nil {
		id := feed.ID
		createdBy := feed.CreatedBy
		createdAt := feed.CreatedAt
		updatedAt := feed.UpdatedAt
		view.ID = &id
		view.Name = feed.Name
		view.FeedURL = feed.FeedURL
		view.SiteURL = feed.SiteURL
		view.Enabled = feed.Enabled
		view.Origin = "custom"
		view.Editable = true
		view.CreatedBy = createdBy
		view.CreatedAt = &createdAt
		view.UpdatedAt = &updatedAt
	} else {
		if u, err := url.Parse(def.UpstreamURL); err == nil {
			view.SiteURL = u.Scheme + "://" + u.Host
		}
	}
	status, itemCount, matchedFindings, matchedProjects, lastError, lastStarted, lastFinished, lastSucceeded, stale, revision := s.newsFeedSyncState(view.Key, src, lastSuccess)
	view.Status = status
	view.ItemCount = itemCount
	view.MatchedFindings = matchedFindings
	view.MatchedProjects = matchedProjects
	view.LastError = lastError
	view.LastStartedAt = lastStarted
	view.LastFinishedAt = lastFinished
	view.LastSucceededAt = lastSucceeded
	view.Stale = stale
	view.UpstreamRevision = revision
	return view
}

func (s *Server) listIntelligenceNewsFeeds(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	custom, err := s.Store.IntelligenceNewsFeeds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	sources, err := s.Store.IntelligenceSources(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	successes, err := s.Store.IntelligenceLastSuccesses(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	srcByKey := make(map[string]*store.IntelligenceSource, len(sources))
	for i := range sources {
		srcByKey[sources[i].Key] = &sources[i]
	}
	envDefs := s.newsFeedEnvDefinitions()
	customKeys := make(map[string]bool, len(custom))
	views := make([]IntelligenceNewsFeedView, 0, len(custom)+len(envDefs))
	for i := range custom {
		feed := custom[i]
		customKeys[feed.Key] = true
		var lastSuccess *time.Time
		if at, ok := successes[feed.Key]; ok {
			t := at
			lastSuccess = &t
		}
		def := newsFeedSourceDefinition(feed.Key, feed.Name, feed.FeedURL)
		views = append(views, s.buildNewsFeedView(&feed, def, srcByKey[feed.Key], lastSuccess))
	}
	for key, def := range envDefs {
		if customKeys[key] {
			continue
		}
		var lastSuccess *time.Time
		if at, ok := successes[key]; ok {
			t := at
			lastSuccess = &t
		}
		views = append(views, s.buildNewsFeedView(nil, def, srcByKey[key], lastSuccess))
	}
	// Origin order: editable organization feeds first, then environment feeds.
	for i := 0; i < len(views); i++ {
		for j := i + 1; j < len(views); j++ {
			if (views[j].Origin == "custom" && views[i].Origin != "custom") ||
				(views[j].Origin == views[i].Origin && views[j].Key < views[i].Key) {
				views[i], views[j] = views[j], views[i]
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"feeds": views, "limits": gin.H{"max_custom_feeds": maxCustomNewsFeeds, "refresh_interval_hours": 1}})
}

func (s *Server) listIntelligenceNewsFeedPresets(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	custom, err := s.Store.IntelligenceNewsFeeds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	envDefs := s.newsFeedEnvDefinitions()
	byKey := map[string]string{}
	byURL := map[string]string{}
	for _, feed := range custom {
		byKey[feed.Key] = "custom"
		byURL[feed.FeedURL] = "custom"
	}
	for key, def := range envDefs {
		byKey[key] = "environment"
		byURL[def.UpstreamURL] = "environment"
	}
	presets := intel.NewsPresets()
	out := make([]newsPresetView, 0, len(presets))
	for _, preset := range presets {
		view := newsPresetView{NewsPreset: preset}
		if origin, ok := byKey[preset.Key]; ok {
			view.Added = true
			view.AddedBy = origin
		} else if origin, ok := byURL[preset.FeedURL]; ok {
			view.Added = true
			view.AddedBy = origin
		}
		out = append(out, view)
	}
	c.JSON(http.StatusOK, gin.H{"presets": out})
}

func (s *Server) discoverIntelligenceNewsFeed(c *gin.Context) {
	var body struct {
		URL string `json:"url"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON with a url")
		return
	}
	if _, err := intel.NormalizeNewsFeedURL(body.URL); err != nil {
		fail(c, http.StatusBadRequest, "invalid_feed_url", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	result, err := intel.DiscoverNewsFeeds(ctx, body.URL)
	if err != nil {
		fail(c, http.StatusUnprocessableEntity, "feed_discovery_failed", err.Error())
		return
	}
	c.JSON(http.StatusOK, result)
}

func truncateNewsFeedName(value string) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) <= newsFeedNameMax {
		return value
	}
	runes := []rune(value)
	return strings.TrimSpace(string(runes[:newsFeedNameMax]))
}

func validateNewsFeedSiteURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	clean, ok := intel.SanitizeEvidenceURL(trimmed)
	if !ok || len(clean) > newsFeedURLMax {
		return "", errors.New("site URL must be a valid HTTP(S) URL up to 2048 characters")
	}
	return clean, nil
}

func (s *Server) uniqueNewsFeedKey(ctx context.Context, orgID uuid.UUID, slug string, explicit bool) (string, error) {
	envDefs := s.newsFeedEnvDefinitions()
	taken := func(candidate string) (bool, error) {
		if _, ok := envDefs[candidate]; ok {
			return true, nil
		}
		if _, err := s.Store.IntelligenceNewsFeedByKey(ctx, orgID, candidate); err == nil {
			return true, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
		return false, nil
	}
	base := "news-" + slug
	occupied, err := taken(base)
	if err != nil {
		return "", err
	}
	if !occupied {
		return base, nil
	}
	if explicit {
		return "", store.ErrExists
	}
	for n := 2; n <= 99; n++ {
		suffix := "-" + strconv.Itoa(n)
		trimmed := strings.TrimRight(slug, "-")
		if len(trimmed)+len(suffix) > 40 {
			trimmed = strings.TrimRight(trimmed[:40-len(suffix)], "-")
		}
		candidate := "news-" + trimmed + suffix
		occupied, err := taken(candidate)
		if err != nil {
			return "", err
		}
		if !occupied {
			return candidate, nil
		}
	}
	return "", store.ErrExists
}

func (s *Server) createNewsFeedRow(ctx context.Context, orgID, userID uuid.UUID, key, name, feedURL, siteURL string) (store.IntelligenceNewsFeed, error) {
	feed, err := s.Store.CreateIntelligenceNewsFeed(ctx, store.IntelligenceNewsFeed{
		OrgID: orgID, Key: key, Name: name, FeedURL: feedURL, SiteURL: siteURL, Enabled: true, CreatedBy: &userID,
	})
	if err != nil {
		return store.IntelligenceNewsFeed{}, err
	}
	def := newsFeedSourceDefinition(key, name, feedURL)
	src := s.newsFeedDefinitionSource(def)
	src.OrgID = orgID
	if _, err := s.Store.EnsureIntelligenceSource(ctx, src); err != nil {
		_, _ = s.Store.DeleteIntelligenceNewsFeed(context.Background(), orgID, feed.ID)
		return store.IntelligenceNewsFeed{}, err
	}
	return feed, nil
}

func (s *Server) createIntelligenceNewsFeed(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	var body struct {
		PresetKey string `json:"preset_key"`
		FeedURL   string `json:"feed_url"`
		Name      string `json:"name"`
		SiteURL   string `json:"site_url"`
		Slug      string `json:"slug"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	custom, err := s.Store.IntelligenceNewsFeeds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	if len(custom) >= maxCustomNewsFeeds {
		fail(c, http.StatusConflict, "feed_limit_reached", "organization news feed limit reached; remove or disable a feed first")
		return
	}
	envDefs := s.newsFeedEnvDefinitions()
	var (
		key, name, feedURL, siteURL string
		slugExplicit                bool
	)
	if strings.TrimSpace(body.PresetKey) != "" {
		preset, ok := intel.NewsPresetByKey(strings.TrimSpace(body.PresetKey))
		if !ok {
			fail(c, http.StatusBadRequest, "unknown_preset", "preset_key is not a known news feed preset")
			return
		}
		key, name, feedURL, siteURL = preset.Key, preset.Name, preset.FeedURL, preset.SiteURL
		if _, ok := envDefs[key]; ok {
			fail(c, http.StatusConflict, "feed_exists", "this feed is already configured through the environment")
			return
		}
		if _, err := s.Store.IntelligenceNewsFeedByKey(ctx, user.OrgID, key); err == nil {
			fail(c, http.StatusConflict, "feed_exists", "this feed is already configured")
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}
		if _, err := s.Store.IntelligenceNewsFeedByURL(ctx, user.OrgID, feedURL); err == nil {
			fail(c, http.StatusConflict, "feed_exists", "this feed URL is already configured")
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}
	} else {
		normalized, err := intel.NormalizeNewsFeedURL(body.FeedURL)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_feed_url", err.Error())
			return
		}
		feedURL = normalized
		if def, ok := s.newsFeedEnvURL(feedURL); ok {
			fail(c, http.StatusConflict, "feed_exists", "this feed is already configured through the environment as "+def.Key)
			return
		}
		if _, err := s.Store.IntelligenceNewsFeedByURL(ctx, user.OrgID, feedURL); err == nil {
			fail(c, http.StatusConflict, "feed_exists", "this feed URL is already configured")
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			s.internalError(c, err)
			return
		}
		inspectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		review, inspectErr := intel.InspectNewsFeedURL(inspectCtx, feedURL)
		cancel()
		if inspectErr != nil {
			fail(c, http.StatusUnprocessableEntity, "feed_invalid", inspectErr.Error())
			return
		}
		name = truncateNewsFeedName(body.Name)
		if name == "" {
			name = truncateNewsFeedName(review.Title)
		}
		if name == "" {
			name = newsFeedHost(feedURL)
		}
		if name == "" {
			fail(c, http.StatusBadRequest, "invalid_name", "feed name is required")
			return
		}
		siteURL = review.SiteURL
		if strings.TrimSpace(body.SiteURL) != "" {
			siteURL, err = validateNewsFeedSiteURL(body.SiteURL)
			if err != nil {
				fail(c, http.StatusBadRequest, "invalid_site_url", err.Error())
				return
			}
		}
		if siteURL, err = validateNewsFeedSiteURL(siteURL); err != nil {
			siteURL = ""
		}
		slug := strings.TrimSpace(body.Slug)
		if slug != "" {
			slugExplicit = true
			slug = strings.TrimPrefix(slug, intel.NewsPrefix)
			if !intel.ValidNewsSlug(slug) {
				fail(c, http.StatusBadRequest, "invalid_slug", "slug must be 1-40 lowercase letters, digits, or hyphens")
				return
			}
		} else {
			slug = intel.NewsSlugFrom(name)
			if slug == "feed" || len(slug) < 3 {
				slug = intel.NewsSlugFrom(name + " " + newsFeedHost(feedURL))
			}
		}
		key, err = s.uniqueNewsFeedKey(ctx, user.OrgID, slug, slugExplicit)
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "feed_exists", "a feed with this slug already exists")
			return
		}
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	feed, err := s.createNewsFeedRow(ctx, user.OrgID, user.ID, key, name, feedURL, siteURL)
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "feed_exists", "this feed is already configured")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if _, err := s.queueNewsFeedSync(ctx, user.OrgID, key); err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "intelligence.news_feed_added", key)
	c.JSON(http.StatusCreated, gin.H{"feed": feed, "sync_queued": true})
}

func (s *Server) applyIntelligenceNewsFeedPresets(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	var body struct {
		Keys []string `json:"keys"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	keys := body.Keys
	if len(keys) == 0 {
		for _, preset := range intel.NewsPresets() {
			keys = append(keys, preset.Key)
		}
	}
	if len(keys) > 20 {
		fail(c, http.StatusBadRequest, "too_many_presets", "at most 20 presets may be applied per request")
		return
	}
	custom, err := s.Store.IntelligenceNewsFeeds(ctx, user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	existingKeys := map[string]bool{}
	existingURLs := map[string]bool{}
	for _, feed := range custom {
		existingKeys[feed.Key] = true
		existingURLs[feed.FeedURL] = true
	}
	envDefs := s.newsFeedEnvDefinitions()
	for key, def := range envDefs {
		existingKeys[key] = true
		existingURLs[def.UpstreamURL] = true
	}
	added := make([]store.IntelligenceNewsFeed, 0, len(keys))
	skipped := make([]newsPresetSkip, 0)
	queued := 0
	for _, rawKey := range keys {
		key := strings.TrimSpace(rawKey)
		preset, ok := intel.NewsPresetByKey(key)
		if !ok {
			skipped = append(skipped, newsPresetSkip{Key: key, Reason: "unknown_preset"})
			continue
		}
		if existingKeys[key] || existingURLs[preset.FeedURL] {
			skipped = append(skipped, newsPresetSkip{Key: key, Reason: "already_configured"})
			continue
		}
		if len(custom)+len(added) >= maxCustomNewsFeeds {
			skipped = append(skipped, newsPresetSkip{Key: key, Reason: "limit_reached"})
			continue
		}
		feed, createErr := s.createNewsFeedRow(ctx, user.OrgID, user.ID, preset.Key, preset.Name, preset.FeedURL, preset.SiteURL)
		if errors.Is(createErr, store.ErrExists) {
			skipped = append(skipped, newsPresetSkip{Key: key, Reason: "already_configured"})
			continue
		}
		if createErr != nil {
			s.internalError(c, createErr)
			return
		}
		existingKeys[feed.Key] = true
		existingURLs[feed.FeedURL] = true
		added = append(added, feed)
		if _, queueErr := s.queueNewsFeedSync(ctx, user.OrgID, feed.Key); queueErr != nil {
			if s.Log != nil {
				s.Log.Warn("queue news feed sync after preset apply", zap.String("key", feed.Key), zap.Error(queueErr))
			}
		} else {
			queued++
		}
	}
	if len(added) > 0 {
		s.Store.Audit(ctx, user.OrgID, &user.ID, "intelligence.news_presets_applied", strings.Join(keys, ","))
	}
	c.JSON(http.StatusOK, gin.H{"added": added, "skipped": skipped, "queued": queued})
}

func (s *Server) updateIntelligenceNewsFeed(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "feed id must be a uuid")
		return
	}
	feed, err := s.Store.IntelligenceNewsFeedByID(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "news feed not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if _, envManaged := s.newsFeedEnvDefinitions()[feed.Key]; envManaged {
		fail(c, http.StatusConflict, "environment_managed", "this feed is configured through the environment and is read-only here")
		return
	}
	var body struct {
		Name    *string `json:"name"`
		FeedURL *string `json:"feed_url"`
		SiteURL *string `json:"site_url"`
		Enabled *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	next := feed
	if body.Name != nil {
		name := truncateNewsFeedName(*body.Name)
		if name == "" {
			fail(c, http.StatusBadRequest, "invalid_name", "name cannot be empty")
			return
		}
		next.Name = name
	}
	if body.SiteURL != nil {
		siteURL, siteErr := validateNewsFeedSiteURL(*body.SiteURL)
		if siteErr != nil {
			fail(c, http.StatusBadRequest, "invalid_site_url", siteErr.Error())
			return
		}
		next.SiteURL = siteURL
	}
	if body.Enabled != nil {
		next.Enabled = *body.Enabled
	}
	feedChanged := false
	if body.FeedURL != nil {
		normalized, normErr := intel.NormalizeNewsFeedURL(*body.FeedURL)
		if normErr != nil {
			fail(c, http.StatusBadRequest, "invalid_feed_url", normErr.Error())
			return
		}
		if normalized != feed.FeedURL {
			if def, ok := s.newsFeedEnvURL(normalized); ok {
				fail(c, http.StatusConflict, "feed_exists", "this feed URL is already configured through the environment as "+def.Key)
				return
			}
			if existing, lookupErr := s.Store.IntelligenceNewsFeedByURL(ctx, user.OrgID, normalized); lookupErr == nil && existing.ID != feed.ID {
				fail(c, http.StatusConflict, "feed_exists", "this feed URL is already configured")
				return
			} else if lookupErr != nil && !errors.Is(lookupErr, store.ErrNotFound) {
				s.internalError(c, lookupErr)
				return
			}
			inspectCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			review, inspectErr := intel.InspectNewsFeedURL(inspectCtx, normalized)
			cancel()
			if inspectErr != nil {
				fail(c, http.StatusUnprocessableEntity, "feed_invalid", inspectErr.Error())
				return
			}
			next.FeedURL = normalized
			if next.SiteURL == "" {
				next.SiteURL = review.SiteURL
			}
			feedChanged = true
		}
	}
	updated, err := s.Store.UpdateIntelligenceNewsFeed(ctx, user.OrgID, id, store.IntelligenceNewsFeedUpdate{
		Name: next.Name, FeedURL: next.FeedURL, SiteURL: next.SiteURL, Enabled: next.Enabled,
	})
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "news feed not found")
		return
	}
	if errors.Is(err, store.ErrExists) {
		fail(c, http.StatusConflict, "feed_exists", "this feed URL is already configured")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if feedChanged || next.Name != feed.Name || next.FeedURL != feed.FeedURL {
		def := newsFeedSourceDefinition(updated.Key, updated.Name, updated.FeedURL)
		src := s.newsFeedDefinitionSource(def)
		src.OrgID = user.OrgID
		if _, err := s.Store.EnsureIntelligenceSource(ctx, src); err != nil {
			s.internalError(c, err)
			return
		}
	}
	shouldQueue := feedChanged || (!feed.Enabled && updated.Enabled)
	queued := false
	if shouldQueue {
		if _, err := s.queueNewsFeedSync(ctx, user.OrgID, updated.Key); err != nil {
			s.internalError(c, err)
			return
		}
		queued = true
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "intelligence.news_feed_updated", updated.Key)
	c.JSON(http.StatusOK, gin.H{"feed": updated, "sync_queued": queued})
}

func (s *Server) deleteIntelligenceNewsFeed(c *gin.Context) {
	user, _ := currentUser(c)
	ctx := c.Request.Context()
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "feed id must be a uuid")
		return
	}
	feed, err := s.Store.IntelligenceNewsFeedByID(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "news feed not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	if _, envManaged := s.newsFeedEnvDefinitions()[feed.Key]; envManaged {
		fail(c, http.StatusConflict, "environment_managed", "this feed is configured through the environment and cannot be removed here")
		return
	}
	deleted, err := s.Store.DeleteIntelligenceNewsFeed(ctx, user.OrgID, id)
	if errors.Is(err, store.ErrNotFound) {
		fail(c, http.StatusNotFound, "not_found", "news feed not found")
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(ctx, user.OrgID, &user.ID, "intelligence.news_feed_removed", deleted.Key)
	c.JSON(http.StatusOK, gin.H{"deleted": true, "key": deleted.Key})
}
