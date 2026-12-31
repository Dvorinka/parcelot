package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

// intelFreshnessWindow is the age after which mirrored intelligence is
// presented as stale rather than current.
const intelFreshnessWindow = 24 * time.Hour

// intelNewsFreshnessWindow matches the hourly security-news refresh cadence:
// headlines older than two hours are presented as stale rather than current.
const intelNewsFreshnessWindow = 2 * time.Hour

func (s *Server) activeIntelligenceDefinitions() []intel.SourceDefinition {
	overrides := map[string]string{
		intel.KEVKey:              s.Cfg.IntelKEVURL,
		intel.EPSSKey:             s.Cfg.IntelEPSSURL,
		intel.OSVKey:              s.Cfg.IntelOSVURL,
		intel.GHSAKey:             s.Cfg.IntelGHSAURL,
		intel.NVDKey:              s.Cfg.IntelNVDURL,
		intel.RustSecKey:          s.Cfg.IntelRustSecURL,
		intel.GoVulnDBKey:         s.Cfg.IntelGoVulnDBURL,
		intel.OpenSSFMaliciousKey: s.Cfg.IntelOpenSSFMaliciousURL,
		intel.PyPAKey:             s.Cfg.IntelPyPAURL,
		intel.VulnrichmentKey:     s.Cfg.IntelVulnrichmentURL,
		intel.OSVNPMKey:           s.Cfg.IntelOSVNPMURL,
		intel.OSVMavenKey:         s.Cfg.IntelOSVMavenURL,
		intel.OSVRubyGemsKey:      s.Cfg.IntelOSVRubyGemsURL,
		intel.OSVNuGetKey:         s.Cfg.IntelOSVNuGetURL,
		intel.OSVComposerKey:      s.Cfg.IntelOSVComposerURL,
		intel.OSVPubKey:           s.Cfg.IntelOSVPubURL,
	}
	defs := intel.Definitions()
	for i := range defs {
		if custom := strings.TrimSpace(overrides[defs[i].Key]); custom != "" {
			defs[i].UpstreamURL = custom
		}
	}
	if customResearch := strings.TrimSpace(s.Cfg.IntelResearchURL); customResearch != "" {
		defs = append(defs, intel.ResearchDefinition(customResearch))
	}
	defs = append(defs, s.Cfg.IntelCSAFProviders...)
	defs = append(defs, s.Cfg.IntelNewsFeeds...)
	for i := range defs {
		if defs[i].Transformer == "parcelot-intel-news" {
			if strings.TrimSpace(defs[i].Owner) == "" {
				defs[i].Owner = "Publisher / operator-configured feed"
			}
			if defs[i].FreshnessSLOHours <= 0 {
				defs[i].FreshnessSLOHours = 24
			}
		}
	}
	return defs
}

func isNewsIntelligenceKey(key string) bool {
	return strings.HasPrefix(key, intel.NewsPrefix)
}

func (s *Server) intelligenceDefinition(key string) (intel.SourceDefinition, bool) {
	for _, def := range s.activeIntelligenceDefinitions() {
		if def.Key == key {
			return def, true
		}
	}
	return intel.SourceDefinition{}, false
}

// validIntelligenceSourceKey accepts built-in/config definitions plus
// organization-managed news feeds stored in intelligence_sources.
func (s *Server) validIntelligenceSourceKey(ctx context.Context, orgID uuid.UUID, key string) bool {
	if _, ok := s.intelligenceDefinition(key); ok {
		return true
	}
	if !isNewsIntelligenceKey(key) {
		return false
	}
	src, err := s.Store.IntelligenceSourceByKey(ctx, orgID, key)
	return err == nil && src.Transformer == "parcelot-intel-news"
}

func (s *Server) ensureIntelligenceSources(ctx context.Context, orgID uuid.UUID) error {
	for _, def := range s.activeIntelligenceDefinitions() {
		if err := intel.ValidateSourceDefinition(def); err != nil {
			return err
		}
		_, err := s.Store.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
			OrgID: orgID, Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: def.License,
			Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// intelligenceSourcesOutOfDate reports whether the org is missing an active
// source definition or its stored provenance metadata drifted from config.
// Reads stay write-free once every configured source row matches.
func (s *Server) intelligenceSourcesOutOfDate(rows []store.IntelligenceSource) bool {
	byKey := make(map[string]store.IntelligenceSource, len(rows))
	for _, row := range rows {
		byKey[row.Key] = row
	}
	for _, def := range s.activeIntelligenceDefinitions() {
		row, ok := byKey[def.Key]
		if !ok || row.Name != def.Name || row.UpstreamURL != def.UpstreamURL || row.License != def.License ||
			row.Attribution != def.Attribution || row.RedistributionClass != def.RedistributionClass ||
			row.Transformer != def.Transformer || row.NormalizationVersion != def.NormalizationVersion {
			return true
		}
	}
	return false
}

func (s *Server) listIntelligenceSources(c *gin.Context) {
	user, _ := currentUser(c)
	// Seeding is a write; do it only when a configured source is missing or
	// its provenance changed, never on every read.
	rows, err := s.Store.IntelligenceSources(c.Request.Context(), user.OrgID)
	if err == nil && s.intelligenceSourcesOutOfDate(rows) {
		if err := s.ensureIntelligenceSources(c.Request.Context(), user.OrgID); err != nil {
			s.internalError(c, err)
			return
		}
		rows, err = s.Store.IntelligenceSources(c.Request.Context(), user.OrgID)
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	successes, err := s.Store.IntelligenceLastSuccesses(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	for i := range rows {
		if at, ok := successes[rows[i].Key]; ok {
			t := at.UTC()
			rows[i].LastSucceededAt = &t
		} else if rows[i].Status == "succeeded" && rows[i].LastFinishedAt != nil {
			t := rows[i].LastFinishedAt.UTC()
			rows[i].LastSucceededAt = &t
		}
		staleAfter := intelFreshnessWindow
		if isNewsIntelligenceKey(rows[i].Key) {
			staleAfter = intelNewsFreshnessWindow
		}
		rows[i].Stale = rows[i].LastSucceededAt == nil || time.Since(*rows[i].LastSucceededAt) > staleAfter
	}
	c.JSON(http.StatusOK, gin.H{"sources": rows})
}

func (s *Server) syncIntelligenceSource(c *gin.Context) {
	user, _ := currentUser(c)
	key := c.Param("key")
	if !s.validIntelligenceSourceKey(c.Request.Context(), user.OrgID, key) {
		fail(c, http.StatusNotFound, "not_found", "intelligence source not found")
		return
	}
	if err := s.ensureIntelligenceSources(c.Request.Context(), user.OrgID); err != nil {
		s.internalError(c, err)
		return
	}
	if err := s.Store.MarkIntelligenceSourceQueued(c.Request.Context(), user.OrgID, key); err != nil {
		s.internalError(c, err)
		return
	}
	payload, _ := json.Marshal(map[string]string{"source_key": key})
	job, err := s.Store.EnqueueJob(c.Request.Context(), user.OrgID, nil, "intelligence.sync", payload, 40)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "intelligence.sync", key)
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func parseOptionalProjectID(c *gin.Context) (*uuid.UUID, bool) {
	value := strings.TrimSpace(c.Query("project_id"))
	if value == "" {
		return nil, true
	}
	id, err := uuid.Parse(value)
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
		return nil, false
	}
	return &id, true
}

func evaluateIntelligenceMatch(policy intel.SeverityPolicy, match store.IntelligenceMatch) intel.MatchEvaluation {
	return intel.EvaluateMatch(policy, intel.MatchEvaluationInput{
		Severity:     match.Severity,
		KEVExploited: match.KEVExploited,
		MaxEPSS:      match.MaxEPSS,
		SourceKeys:   matchedSourceKeys(match.Signals),
	})
}

func (s *Server) getSeverityPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	policy, err := s.Store.SeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (s *Server) upsertSeverityPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	body := intel.DefaultSeverityPolicy()
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid severity policy json")
		return
	}
	clean, err := body.NormalizeAndValidate()
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_policy", err.Error())
		return
	}
	stored, err := s.Store.UpsertSeverityPolicy(c.Request.Context(), user.OrgID, clean, &user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "intelligence.policy_updated", user.OrgID.String())
	c.JSON(http.StatusOK, gin.H{"policy": stored})
}

func (s *Server) resetSeverityPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	policy, err := s.Store.ResetSeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "intelligence.policy_reset", user.OrgID.String())
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func matchedSourceKeys(raw json.RawMessage) []string {
	var signals []struct {
		SourceKey string `json:"source_key"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &signals) != nil {
		return nil
	}
	seen := make(map[string]bool, len(signals))
	out := make([]string, 0, len(signals))
	for _, sig := range signals {
		if sig.SourceKey != "" && !seen[sig.SourceKey] {
			seen[sig.SourceKey] = true
			out = append(out, sig.SourceKey)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) listIntelligenceMatches(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, ok := parseOptionalProjectID(c)
	if !ok || !s.ensureOptionalProjectRead(c, user, projectID) {
		return
	}
	limit, offset, ok := dependencyPageParams(c)
	if !ok {
		return
	}
	signal := strings.ToLower(strings.TrimSpace(c.Query("signal")))
	switch signal {
	case "", "all", "kev", "high_epss", "crit_high":
	default:
		fail(c, http.StatusBadRequest, "invalid_signal", "signal must be all, kev, high_epss, or crit_high")
		return
	}
	sourceKey := strings.TrimSpace(c.Query("source"))
	if sourceKey != "" {
		if !s.validIntelligenceSourceKey(c.Request.Context(), user.OrgID, sourceKey) {
			fail(c, http.StatusBadRequest, "invalid_source", "source must be a valid intelligence mirror key")
			return
		}
	}
	sortBy := strings.ToLower(strings.TrimSpace(c.Query("sort")))
	switch sortBy {
	case "", "priority", "epss", "severity", "recent":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be priority, epss, severity, or recent")
		return
	}
	policy, err := s.Store.SeverityPolicy(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	rows, summary, total, err := s.Store.IntelligenceMatchesFiltered(c.Request.Context(), user.OrgID, store.IntelligenceMatchFilter{
		ProjectID:         projectID,
		Signal:            signal,
		Source:            sourceKey,
		Ecosystem:         strings.TrimSpace(c.Query("ecosystem")),
		Sort:              sortBy,
		Query:             strings.TrimSpace(c.Query("q")),
		EPSSHighThreshold: policy.EPSSHighThreshold,
		Limit:             limit,
		Offset:            offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	enriched := make([]gin.H, 0, len(rows))
	for _, row := range rows {
		eval := evaluateIntelligenceMatch(policy.SeverityPolicy, row)
		signals := json.RawMessage(row.Signals)
		if len(signals) == 0 {
			signals = json.RawMessage(`[]`)
		}
		enriched = append(enriched, gin.H{
			"scan_finding_id": row.ScanFindingID, "project_id": row.ProjectID, "project_name": row.ProjectName,
			"scan_request_id": row.ScanRequestID, "scan_run_id": row.ScanRunID,
			"vulnerability_id": row.VulnerabilityID, "summary": row.Summary, "severity": row.Severity,
			"package_purl": row.PackagePURL, "package_name": row.PackageName, "package_version": row.PackageVersion,
			"ecosystem": row.Ecosystem, "source_path": row.SourcePath, "signals": signals,
			"max_epss": row.MaxEPSS, "max_epss_percentile": row.MaxEPSSPercentile, "kev_exploited": row.KEVExploited,
			"finished_at": row.FinishedAt, "exploitation_likelihood": eval.ExploitationLikelihood,
			"effective_severity": eval.EffectiveSeverity, "priority_score": eval.PriorityScore,
			"score_breakdown": eval.ScoreBreakdown, "priority_explanation": eval.PriorityExplanation,
		})
	}
	c.JSON(http.StatusOK, gin.H{"matches": enriched, "summary": summary, "policy": policy, "page": gin.H{"limit": limit, "offset": offset, "total": total}})
}

func (s *Server) listIntelligenceItems(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 25, 200)
	if !ok {
		return
	}
	sourceKey := strings.TrimSpace(c.Query("source"))
	if sourceKey != "" {
		if !s.validIntelligenceSourceKey(c.Request.Context(), user.OrgID, sourceKey) {
			fail(c, http.StatusBadRequest, "invalid_source", "source must be a valid intelligence mirror key")
			return
		}
	}
	kind := strings.ToLower(strings.TrimSpace(c.Query("kind")))
	switch kind {
	case "", "advisories", "all", "kev", "malware", "scores":
	default:
		fail(c, http.StatusBadRequest, "invalid_kind", "kind must be advisories, all, kev, malware, or scores")
		return
	}
	sortBy := strings.ToLower(strings.TrimSpace(c.Query("sort")))
	switch sortBy {
	case "", "recent", "impact", "due_date", "epss", "id":
	default:
		fail(c, http.StatusBadRequest, "invalid_sort", "sort must be recent, impact, due_date, epss, or id")
		return
	}
	matchedOnly, ok := parseBoolQuery(c, "matched_only")
	if !ok {
		return
	}
	items, summary, total, err := s.Store.IntelligenceItemsFiltered(c.Request.Context(), user.OrgID, store.IntelligenceItemsFilter{
		Source:      sourceKey,
		Kind:        kind,
		MatchedOnly: matchedOnly,
		Query:       strings.TrimSpace(c.Query("q")),
		Sort:        sortBy,
		Limit:       limit,
		Offset:      offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":   items,
		"summary": summary,
		"page":    gin.H{"limit": limit, "offset": offset, "total": total},
	})
}

// intelItemIterator adapts a pull parser to store.IntelligenceItemIterator.
type intelItemIterator struct {
	next     func() (intel.Item, bool, error)
	nonEmpty string
	count    int
}

func (it *intelItemIterator) Next() (store.IntelligenceItemInput, bool, error) {
	item, ok, err := it.next()
	if err != nil || !ok {
		if err == nil && !ok && it.nonEmpty != "" && it.count == 0 {
			return store.IntelligenceItemInput{}, false, fmt.Errorf("%s", it.nonEmpty)
		}
		return store.IntelligenceItemInput{}, false, err
	}
	it.count++
	return store.IntelligenceItemInput(item), true, nil
}

func (s *Server) acquireIntelImport(ctx context.Context) (func(), error) {
	s.intelImportOnce.Do(func() { s.intelImportSem = make(chan struct{}, 1) })
	select {
	case s.intelImportSem <- struct{}{}:
		return func() { <-s.intelImportSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) intelETag(key string) string {
	s.intelETagMu.Lock()
	defer s.intelETagMu.Unlock()
	return s.intelETags[key]
}

func (s *Server) setIntelETag(key, etag string) {
	if etag == "" {
		return
	}
	s.intelETagMu.Lock()
	defer s.intelETagMu.Unlock()
	if s.intelETags == nil {
		s.intelETags = map[string]string{}
	}
	s.intelETags[key] = etag
}

// performIntelligenceSync fetches, validates, replaces, and rematches one
// customer-local intelligence mirror. Sync is explicit job execution in the
// trusted control plane; scanner workers never receive network credentials.
// Heavy mirrors stream through a bounded on-disk spool and are replaced one
// row at a time; an unchanged feed (ETag 304 or matching RawSHA256 on a
// previously succeeded source) short-circuits without rewriting the mirror.
func (s *Server) performIntelligenceSync(ctx context.Context, orgID uuid.UUID, key string) error {
	release, err := s.acquireIntelImport(ctx)
	if err != nil {
		return err
	}
	defer release()
	if err := s.ensureIntelligenceSources(ctx, orgID); err != nil {
		return err
	}
	source, err := s.Store.IntelligenceSourceByKey(ctx, orgID, key)
	if err != nil {
		return err
	}
	if err := s.Store.MarkIntelligenceSourceRunning(ctx, source.ID); err != nil {
		return err
	}
	startedAt := time.Now()
	failSync := func(err error) error {
		_ = s.Store.MarkIntelligenceSourceFailed(context.Background(), source.ID, err)
		failCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s.recordFailedIntelligenceDelta(failCtx, orgID, source, startedAt, err)
		cancel()
		return err
	}
	// Unchanged feeds keep their mirror and matches; only the finish stamp moves.
	unchanged := func() error {
		s.recordDebouncedIntelligenceDelta(ctx, orgID, source, startedAt, "unchanged raw sha256")
		if err := s.Store.MarkIntelligenceSourceSucceeded(ctx, source.ID, source.ItemCount, source.RawSHA256, source.UpstreamRevision); err != nil {
			return failSync(err)
		}
		s.Store.Audit(ctx, orgID, nil, "intelligence.synced", fmt.Sprintf("%s:unchanged", key))
		return nil
	}
	isUnchanged := func(rawSHA string) bool {
		return rawSHA != "" && source.Status == "succeeded" && source.RawSHA256 == rawSHA
	}
	finishParsed := func(items []intel.Item, revision, rawSHA string) error {
		if isUnchanged(rawSHA) {
			return unchanged()
		}
		inputs := make([]store.IntelligenceItemInput, 0, len(items))
		for _, item := range items {
			inputs = append(inputs, store.IntelligenceItemInput(item))
		}
		delta, count, err := s.Store.ReplaceIntelligenceItemsDelta(ctx, orgID, source.ID, inputs)
		if err != nil {
			return failSync(err)
		}
		if err := s.reconcileIntelligenceDelta(ctx, orgID, source, delta, startedAt); err != nil {
			return failSync(err)
		}
		if err := s.Store.MarkIntelligenceSourceSucceeded(ctx, source.ID, count, rawSHA, revision); err != nil {
			return failSync(err)
		}
		s.Store.Audit(ctx, orgID, nil, "intelligence.synced", fmt.Sprintf("%s:%d", key, count))
		return nil
	}

	var maxBytes int64 = 128 << 20
	var headers map[string]string
	fetchURL := source.UpstreamURL
	switch key {
	case intel.OSVKey, intel.RustSecKey, intel.GoVulnDBKey, intel.PyPAKey,
		intel.OSVNPMKey, intel.OSVMavenKey, intel.OSVRubyGemsKey, intel.OSVNuGetKey, intel.OSVComposerKey, intel.OSVPubKey:
		maxBytes = 256 << 20
	case intel.VulnrichmentKey:
		maxBytes = 512 << 20
	case intel.GHSAKey:
		headers = map[string]string{
			"Accept":               "application/vnd.github+json",
			"X-GitHub-Api-Version": "2022-11-28",
		}
		if s.Cfg.IntelGHSAToken != "" {
			headers["Authorization"] = "Bearer " + s.Cfg.IntelGHSAToken
		}
	case intel.OpenSSFMaliciousKey:
		maxBytes = 256 << 20
		if strings.Contains(strings.ToLower(source.UpstreamURL), "api.github.com") {
			headers = map[string]string{
				"Accept":               "application/vnd.github+json",
				"X-GitHub-Api-Version": "2022-11-28",
			}
			if s.Cfg.IntelGHSAToken != "" {
				headers["Authorization"] = "Bearer " + s.Cfg.IntelGHSAToken
			}
		}
	case intel.NVDKey:
		if s.Cfg.IntelNVDAPIKey != "" {
			headers = map[string]string{"apiKey": s.Cfg.IntelNVDAPIKey}
		}
		fetchURL = nvdRollingWindowURL(fetchURL, time.Now().UTC())
	case intel.CommunityResearchKey:
		headers = map[string]string{"Accept": "application/json"}
		if s.Cfg.IntelResearchToken != "" {
			headers["Authorization"] = "Bearer " + s.Cfg.IntelResearchToken
		}
	default:
		if isNewsIntelligenceKey(key) {
			// Publisher feeds are small; cap them tightly so one feed cannot
			// monopolize control-plane memory or sync time.
			maxBytes = 8 << 20
			headers = map[string]string{
				"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.1",
			}
		}
	}
	if etag := s.intelETag(key); etag != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		headers["If-None-Match"] = etag
	}

	isZIPSource := key == intel.OSVKey || key == intel.RustSecKey || key == intel.GoVulnDBKey || key == intel.PyPAKey ||
		key == intel.OSVNPMKey || key == intel.OSVMavenKey || key == intel.OSVRubyGemsKey || key == intel.OSVNuGetKey ||
		key == intel.OSVComposerKey || key == intel.OSVPubKey || key == intel.VulnrichmentKey ||
		(key == intel.OpenSSFMaliciousKey && !strings.Contains(strings.ToLower(source.UpstreamURL), "api.github.com"))

	switch {
	case key == intel.NVDKey:
		// NVD allows 5 requests per rolling 30 seconds without an API key and
		// 50 with one; page the whole window instead of trusting one page.
		pause := 6 * time.Second
		if s.Cfg.IntelNVDAPIKey != "" {
			pause = time.Second
		}
		window, err := intel.FetchNVDWindow(ctx, fetchURL, maxBytes, headers, nvdMaxPages, pause, 500000)
		if err != nil {
			return failSync(err)
		}
		if err := validateNVDWindowCoverage(window); err != nil {
			// Never replace a complete previous mirror with a partial window:
			// missing CVEs would look like fixed advisories.
			return failSync(err)
		}
		return finishParsed(window.Items, window.Revision, window.RawSHA256)

	case key == intel.GHSAKey || (key == intel.OpenSSFMaliciousKey && strings.Contains(strings.ToLower(source.UpstreamURL), "api.github.com")):
		data, _, err := intel.FetchPaginatedGitHubAdvisories(ctx, fetchURL, maxBytes, headers, 10)
		if err != nil {
			return failSync(err)
		}
		sum := sha256.Sum256(data)
		rawSHA := hex.EncodeToString(sum[:])
		if isUnchanged(rawSHA) {
			return unchanged()
		}
		items, revision, err := intel.ParseGHSA(data, 500000)
		if err != nil {
			return failSync(err)
		}
		return finishParsed(items, revision, rawSHA)

	case isZIPSource || key == intel.EPSSKey:
		spool, notModified, err := intel.FetchToSpool(ctx, fetchURL, maxBytes, headers)
		if err != nil {
			return failSync(err)
		}
		if notModified {
			return unchanged()
		}
		defer func() { _ = spool.Remove() }()
		s.setIntelETag(key, spool.ETag)
		if isUnchanged(spool.SHA256) {
			return unchanged()
		}
		file, err := os.Open(spool.Path)
		if err != nil {
			return failSync(err)
		}
		defer func() { _ = file.Close() }()
		if key == intel.EPSSKey {
			parser, err := intel.NewEPSSParser(file, 1000000)
			if err != nil {
				return failSync(err)
			}
			delta, count, err := s.Store.ReplaceIntelligenceItemsDeltaStream(ctx, orgID, source.ID, &intelItemIterator{next: parser.Next})
			if err != nil {
				return failSync(err)
			}
			if err := s.reconcileIntelligenceDelta(ctx, orgID, source, delta, startedAt); err != nil {
				return failSync(err)
			}
			if err := s.Store.MarkIntelligenceSourceSucceeded(ctx, source.ID, count, spool.SHA256, parser.Revision()); err != nil {
				return failSync(err)
			}
			s.Store.Audit(ctx, orgID, nil, "intelligence.synced", fmt.Sprintf("%s:%d", key, count))
			return nil
		}
		// OpenSSF may serve a GHSA JSON array instead of a ZIP from a
		// non-GitHub mirror; peek at the first meaningful byte.
		if key == intel.OpenSSFMaliciousKey {
			peek := make([]byte, 1)
			if _, err := file.ReadAt(peek, 0); err == nil && peek[0] == '[' {
				data := make([]byte, spool.Size)
				if _, err := file.ReadAt(data, 0); err != nil && err != io.EOF {
					return failSync(err)
				}
				items, revision, err := intel.ParseOpenSSFMalicious(data, 500000)
				if err != nil {
					return failSync(err)
				}
				return finishParsed(items, revision, spool.SHA256)
			}
		}
		type archiveParser interface {
			Next() (intel.Item, bool, error)
			Revision() string
		}
		var parser archiveParser
		if key == intel.VulnrichmentKey {
			vp, err := intel.NewVulnrichmentParser(file, spool.Size, 500000)
			if err != nil {
				return failSync(err)
			}
			parser = vp
		} else {
			osvParser, ok, err := intel.NewArchiveParserForSource(key, file, spool.Size, 500000)
			if err != nil {
				return failSync(err)
			}
			if !ok {
				return failSync(fmt.Errorf("unknown intelligence source %q", key))
			}
			parser = osvParser
		}
		it := &intelItemIterator{next: parser.Next, nonEmpty: "archive contains no active advisories"}
		delta, count, err := s.Store.ReplaceIntelligenceItemsDeltaStream(ctx, orgID, source.ID, it)
		if err != nil {
			return failSync(err)
		}
		if err := s.reconcileIntelligenceDelta(ctx, orgID, source, delta, startedAt); err != nil {
			return failSync(err)
		}
		if err := s.Store.MarkIntelligenceSourceSucceeded(ctx, source.ID, count, spool.SHA256, parser.Revision()); err != nil {
			return failSync(err)
		}
		s.Store.Audit(ctx, orgID, nil, "intelligence.synced", fmt.Sprintf("%s:%d", key, count))
		return nil

	default:
		data, _, err := intel.FetchWithHeaders(ctx, fetchURL, maxBytes, headers)
		if err != nil {
			return failSync(err)
		}
		sum := sha256.Sum256(data)
		rawSHA := hex.EncodeToString(sum[:])
		if isUnchanged(rawSHA) {
			return unchanged()
		}
		var items []intel.Item
		var revision string
		switch {
		case key == intel.KEVKey:
			items, revision, err = intel.ParseKEV(data)
		case key == intel.CommunityResearchKey:
			items, revision, err = intel.ParseResearchFeed(data, 500000)
		case source.Transformer == intel.CSAFTransformer || strings.HasPrefix(key, "csaf-"):
			items, revision, err = intel.ParseCSAFAdvisories(data, 500000)
		case isNewsIntelligenceKey(key):
			items, revision, err = intel.ParseNews(data)
		default:
			err = fmt.Errorf("unknown intelligence source %q", key)
		}
		if err != nil {
			return failSync(err)
		}
		return finishParsed(items, revision, rawSHA)
	}
}

// intelSourceSeedInterval bounds how often the scheduler discovers newly
// configured sources for existing organizations.
const intelSourceSeedInterval = 5 * time.Minute

// seedMissingIntelligenceSources creates rows for configured sources that an
// organization does not have yet (for example a newly added news feed). It is
// idempotent and throttled so steady-state ticks perform no writes.
func (s *Server) seedMissingIntelligenceSources(ctx context.Context) error {
	now := time.Now().UnixNano()
	last := s.lastIntelligenceSeed.Load()
	if last != 0 && time.Duration(now-last) < intelSourceSeedInterval {
		return nil
	}
	if !s.lastIntelligenceSeed.CompareAndSwap(last, now) {
		return nil
	}
	defs := s.activeIntelligenceDefinitions()
	items := make([]store.IntelligenceSource, 0, len(defs))
	for _, def := range defs {
		items = append(items, store.IntelligenceSource{
			Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: def.License,
			Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
	}
	if err := s.Store.EnsureIntelligenceSourcesForAllOrgs(ctx, items); err != nil {
		// Allow the next scheduler tick to retry after a transient failure.
		s.lastIntelligenceSeed.Store(last)
		return err
	}
	return nil
}

// ProcessDueIntelligenceSync enqueues bounded background refreshes for
// lightweight threat and advisory mirrors (excluding the multi-GB full OSV dump)
// that have never synced or are older than 24 hours. Operator-configured
// security-news feeds refresh hourly so their headlines stay timely.
func (s *Server) ProcessDueIntelligenceSync(ctx context.Context) error {
	if err := s.seedMissingIntelligenceSources(ctx); err != nil {
		return err
	}
	now := time.Now().UTC()
	dailyKeys := []string{
		intel.KEVKey, intel.EPSSKey, intel.RustSecKey,
		intel.GoVulnDBKey, intel.GHSAKey, intel.OpenSSFMaliciousKey,
		intel.PyPAKey, intel.NVDKey,
	}
	if strings.TrimSpace(s.Cfg.IntelResearchURL) != "" {
		dailyKeys = append(dailyKeys, intel.CommunityResearchKey)
	}
	newsKeys := make([]string, 0, len(s.Cfg.IntelNewsFeeds))
	for _, def := range s.Cfg.IntelNewsFeeds {
		newsKeys = append(newsKeys, def.Key)
	}
	due, err := s.Store.DueIntelligenceSources(ctx, dailyKeys, now.Add(-24*time.Hour), 10)
	if err != nil {
		return err
	}
	newsDue, err := s.Store.DueNewsIntelligenceSources(ctx, newsKeys, now.Add(-time.Hour), 10)
	if err != nil {
		return err
	}
	due = append(due, newsDue...)
	for _, src := range due {
		if err := s.Store.MarkIntelligenceSourceQueued(ctx, src.OrgID, src.Key); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]string{"source_key": src.Key})
		if _, err := s.Store.EnqueueJob(ctx, src.OrgID, nil, "intelligence.sync", payload, 40); err != nil {
			return err
		}
	}
	return nil
}

// nvdMaxPages bounds one NVD window sync to 500,000 CVEs (2,000 per page),
// matching the parser row bound. Larger windows fail closed instead of
// replacing the mirror with partial coverage.
const nvdMaxPages = 250

func validateNVDWindowCoverage(window intel.NVDWindow) error {
	if !window.Complete {
		return fmt.Errorf("NVD window is incomplete: received %d of %d CVEs; refusing to replace the previous mirror with partial coverage", window.Fetched, window.TotalResults)
	}
	return nil
}

func nvdRollingWindowURL(rawURL string, now time.Time) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Hostname(), "services.nvd.nist.gov") {
		return rawURL
	}
	q := u.Query()
	if q.Has("lastModStartDate") || q.Has("pubStartDate") {
		return rawURL
	}
	end := now.UTC()
	start := end.Add(-119 * 24 * time.Hour)
	q.Set("lastModStartDate", start.Format("2006-01-02T15:04:05.000Z"))
	q.Set("lastModEndDate", end.Format("2006-01-02T15:04:05.000Z"))
	u.RawQuery = q.Encode()
	return u.String()
}
