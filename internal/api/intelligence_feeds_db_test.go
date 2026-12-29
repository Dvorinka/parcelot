//go:build dbtest

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestIntelligenceNewsFeedManagementDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-news-feeds-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	server := newCIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, server, user.Email, password)

	const feedBody = `<?xml version="1.0"?><rss version="2.0"><channel>
		<title>Example Security News</title>
		<link>https://news.example/</link>
		<item>
			<title>Critical CVE-2026-12345 flaw disclosed</title>
			<link>https://news.example/story-1</link>
			<description>References GHSA-abcd-efgh-ijkl.</description>
			<pubDate>Mon, 02 Feb 2026 09:00:00 GMT</pubDate>
		</item>
	</channel></rss>`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><head><link rel="alternate" type="application/rss+xml" href="/rss.xml"></head><body>Example</body></html>`)
	})
	mux.HandleFunc("/rss.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = io.WriteString(w, feedBody)
	})
	feedSrv := httptest.NewServer(mux)
	defer feedSrv.Close()

	// Presets are listed with added state.
	rec := doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/feeds/presets", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET presets status=%d body=%s", rec.Code, rec.Body.String())
	}
	var presetsResp struct {
		Presets []newsPresetView `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &presetsResp); err != nil {
		t.Fatalf("decode presets: %v", err)
	}
	if len(presetsResp.Presets) < 8 || presetsResp.Presets[0].Key == "" || presetsResp.Presets[0].Added {
		t.Fatalf("unexpected presets: %+v", presetsResp.Presets)
	}

	// HTML feed discovery returns preview metadata without saving anything.
	rec = doJSONRequest(server, http.MethodPost, "/api/v1/intelligence/feeds/discover", map[string]any{"url": feedSrv.URL + "/"}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST discover status=%d body=%s", rec.Code, rec.Body.String())
	}
	var discovery intel.NewsDiscovery
	if err := json.Unmarshal(rec.Body.Bytes(), &discovery); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if len(discovery.Candidates) != 1 || discovery.Candidates[0].FeedURL != feedSrv.URL+"/rss.xml" || discovery.Candidates[0].ItemCount != 1 {
		t.Fatalf("discovery = %+v", discovery)
	}
	rec = doJSONRequest(server, http.MethodPost, "/api/v1/intelligence/feeds/discover", map[string]any{"url": "http://public.example/feed"}, nil, cookie)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_feed_url" {
		t.Fatalf("discover invalid status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Create a custom feed from a verified URL.
	rec = doJSONRequest(server, http.MethodPost, "/api/v1/intelligence/feeds", map[string]any{
		"feed_url": feedSrv.URL + "/rss.xml", "name": "Example Security", "site_url": "https://news.example/",
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST feeds status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Feed       store.IntelligenceNewsFeed `json:"feed"`
		SyncQueued bool                       `json:"sync_queued"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created feed: %v", err)
	}
	feed := created.Feed
	if !created.SyncQueued || !strings.HasPrefix(feed.Key, "news-") || feed.CreatedBy == nil || *feed.CreatedBy != user.ID || !feed.Enabled {
		t.Fatalf("created feed = %+v sync_queued=%v", feed, created.SyncQueued)
	}

	// Duplicate URL is rejected.
	rec = doJSONRequest(server, http.MethodPost, "/api/v1/intelligence/feeds", map[string]any{"feed_url": feedSrv.URL + "/rss.xml"}, nil, cookie)
	if rec.Code != http.StatusConflict || apiErrorCode(t, rec) != "feed_exists" {
		t.Fatalf("duplicate create status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Listing shows the queued custom feed and source state.
	rec = doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/feeds", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET feeds status=%d body=%s", rec.Code, rec.Body.String())
	}
	var feedsResp struct {
		Feeds []IntelligenceNewsFeedView `json:"feeds"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &feedsResp)
	var view *IntelligenceNewsFeedView
	for i := range feedsResp.Feeds {
		if feedsResp.Feeds[i].Key == feed.Key {
			view = &feedsResp.Feeds[i]
		}
	}
	if view == nil || view.Origin != "custom" || !view.Editable || view.Status != "queued" || view.ID == nil || *view.ID != feed.ID {
		t.Fatalf("feed view = %+v", view)
	}

	// Run the sync directly and verify items and freshness appear.
	if err := server.performIntelligenceSync(ctx, user.OrgID, feed.Key); err != nil {
		t.Fatalf("performIntelligenceSync: %v", err)
	}
	rec = doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/feeds", nil, nil, cookie)
	_ = json.Unmarshal(rec.Body.Bytes(), &feedsResp)
	view = nil
	for i := range feedsResp.Feeds {
		if feedsResp.Feeds[i].Key == feed.Key {
			view = &feedsResp.Feeds[i]
		}
	}
	if view == nil || view.Status != "succeeded" || view.ItemCount != 1 || view.LastSucceededAt == nil || view.Stale {
		t.Fatalf("synced feed view = %+v", view)
	}
	rec = doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/items?source="+feed.Key, nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CVE-2026-12345") {
		t.Fatalf("custom source items status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Disable, then re-enable and rename.
	rec = doJSONRequest(server, http.MethodPatch, "/api/v1/intelligence/feeds/"+feed.ID.String(), map[string]any{"enabled": false, "name": "Renamed Security"}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated struct {
		Feed       store.IntelligenceNewsFeed `json:"feed"`
		SyncQueued bool                       `json:"sync_queued"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &updated)
	if updated.Feed.Enabled || updated.Feed.Name != "Renamed Security" || updated.SyncQueued {
		t.Fatalf("updated feed = %+v sync_queued=%v", updated.Feed, updated.SyncQueued)
	}
	rec = doJSONRequest(server, http.MethodPatch, "/api/v1/intelligence/feeds/"+feed.ID.String(), map[string]any{"enabled": true}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &updated)
	if !updated.Feed.Enabled || !updated.SyncQueued {
		t.Fatalf("reenabled feed = %+v sync_queued=%v", updated.Feed, updated.SyncQueued)
	}

	// Unknown preset keys are reported as skipped without failing the request.
	rec = doJSONRequest(server, http.MethodPost, "/api/v1/intelligence/feeds/apply-presets", map[string]any{"keys": []string{"news-does-not-exist"}}, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "unknown_preset") {
		t.Fatalf("apply presets status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Delete removes the feed and its mirror source.
	rec = doJSONRequest(server, http.MethodDelete, "/api/v1/intelligence/feeds/"+feed.ID.String(), nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE feed status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := st.IntelligenceSourceByKey(ctx, user.OrgID, feed.Key); err == nil {
		t.Fatal("source still exists after feed delete")
	}
	rec = doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/feeds", nil, nil, cookie)
	if strings.Contains(rec.Body.String(), feed.Key) {
		t.Fatalf("deleted feed still listed: %s", rec.Body.String())
	}

	if customNow, err := st.IntelligenceNewsFeeds(ctx, user.OrgID); err != nil || len(customNow) != 0 {
		t.Fatalf("custom feeds before env block = %+v, err=%v", customNow, err)
	}

	// Environment-configured feeds are listed read-only and presets mark them added.
	server.Cfg.IntelNewsFeeds = []intel.SourceDefinition{{
		Key: "news-bleepingcomputer", Name: "Security news / bleepingcomputer",
		UpstreamURL: "https://www.bleepingcomputer.com/feed/", License: "Publisher terms apply",
		Attribution: "www.bleepingcomputer.com", RedistributionClass: "restricted_review",
		Transformer: "parcelot-intel-news", NormalizationVersion: 1,
	}}
	rec = doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/feeds", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET feeds with env source status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envFeedsResp struct {
		Feeds []IntelligenceNewsFeedView `json:"feeds"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &envFeedsResp)
	envView := (*IntelligenceNewsFeedView)(nil)
	for i := range envFeedsResp.Feeds {
		if envFeedsResp.Feeds[i].Key == "news-bleepingcomputer" {
			envView = &envFeedsResp.Feeds[i]
		}
	}
	if envView == nil || envView.Origin != "environment" || envView.Editable || !envView.Enabled || envView.ID != nil {
		t.Fatalf("environment feed view = %+v", envView)
	}
	rec = doJSONRequest(server, http.MethodGet, "/api/v1/intelligence/feeds/presets", nil, nil, cookie)
	_ = json.Unmarshal(rec.Body.Bytes(), &presetsResp)
	foundPreset := false
	for _, preset := range presetsResp.Presets {
		if preset.Key == "news-bleepingcomputer" && preset.Added && preset.AddedBy == "environment" {
			foundPreset = true
		}
	}
	if !foundPreset {
		t.Fatalf("preset added_by environment not reported: %+v", presetsResp.Presets)
	}
}
