//go:build dbtest

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestWatchtowerBriefExplicitIDNewsAndUnverifiedDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-watchtower-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "watch-" + uuid.NewString()[:8], Name: "watch",
		Provider: "github", RepoFullName: "acme/watch", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	seedDeltaFinding(t, st, owner, project.ID, "CVE-2026-54321")

	now := time.Now().UTC().Format(time.RFC1123Z)
	feed := `<?xml version="1.0"?><rss version="2.0"><channel>
		<item><title>Patch for CVE-2026-54321 released</title><link>https://news.example/story-1</link>
		<description>Vendor advisory references CVE-2026-54321.</description><pubDate>` + now + `</pubDate></item>
		<item><title>Opinion: supply chain trends this quarter</title><link>https://news.example/story-2</link>
		<description>General commentary with no vulnerability identifier.</description><pubDate>` + now + `</pubDate></item>
	</channel></rss>`
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = io.WriteString(w, feed)
	}))
	defer feedSrv.Close()
	key := intel.NewsPrefix + "watchfixture"
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080",
		IntelNewsFeeds: []intel.SourceDefinition{{
			Key: key, Name: "Security news / watchfixture", UpstreamURL: feedSrv.URL + "/feed.xml",
			License: "Publisher terms apply", Attribution: "news.example",
			RedistributionClass: "restricted_review", Transformer: "parcelot-intel-news",
			NormalizationVersion: 1, Owner: "Publisher / operator-configured feed", FreshnessSLOHours: 24,
		}},
	}
	srv := New(cfg, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	if err := srv.seedMissingIntelligenceSources(ctx); err != nil {
		t.Fatalf("seedMissingIntelligenceSources: %v", err)
	}
	if err := srv.performIntelligenceSync(ctx, owner.OrgID, key); err != nil {
		t.Fatalf("performIntelligenceSync news: %v", err)
	}
	newsSource, err := st.IntelligenceSourceByKey(ctx, owner.OrgID, key)
	if err != nil {
		t.Fatal(err)
	}
	// Exact-identifier matching links only the CVE headline; the unlinked item has no match and creates no findings.
	if err := st.RebuildIntelligenceMatchesForSource(ctx, owner.OrgID, newsSource.ID); err != nil {
		t.Fatal(err)
	}
	var totalFindings int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*)::int FROM scan_findings WHERE org_id=$1`, owner.OrgID).Scan(&totalFindings); err != nil {
		t.Fatal(err)
	}
	if totalFindings != 1 {
		t.Fatalf("news sync/rebuild auto-created findings: count=%d want 1", totalFindings)
	}
	var linkedMatches, unlinkedMatches int
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*)::int FROM intelligence_matches m JOIN intelligence_items i ON i.id=m.intelligence_item_id
		WHERE m.org_id=$1 AND i.source_id=$2 AND i.vulnerability_name='Patch for CVE-2026-54321 released'`, owner.OrgID, newsSource.ID).Scan(&linkedMatches); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*)::int FROM intelligence_matches m JOIN intelligence_items i ON i.id=m.intelligence_item_id
		WHERE m.org_id=$1 AND i.source_id=$2 AND i.vulnerability_name='Opinion: supply chain trends this quarter'`, owner.OrgID, newsSource.ID).Scan(&unlinkedMatches); err != nil {
		t.Fatal(err)
	}
	if linkedMatches != 1 || unlinkedMatches != 0 {
		t.Fatalf("news matches linked=%d unlinked=%d, want 1/0", linkedMatches, unlinkedMatches)
	}
	// Advisory delta event for the same CVE is relevant; unrelated or unidentifier news stays unverified.
	if err := st.InsertIntelligenceDeltaEvents(ctx, owner.OrgID, newsSource.ID, key, []store.IntelligenceDeltaEventInput{{
		SourceKey: key, EventType: "advisory.changed", SubjectKey: "CVE-2026-54321", ExternalID: "CVE-2026-54321",
		Payload: map[string]any{"changed": 1},
	}}); err != nil {
		t.Fatal(err)
	}

	brief, err := st.WatchtowerBrief(ctx, owner.OrgID, nil, 30)
	if err != nil {
		t.Fatalf("WatchtowerBrief: %v", err)
	}
	if brief.Summary.MatchedNews != 1 || brief.Summary.UnverifiedNews != 1 || brief.Summary.AdvisoryChanges != 1 || brief.Summary.RelevantChanges != 2 || brief.Summary.AffectedProjects != 1 {
		t.Fatalf("watchtower summary = %+v", brief.Summary)
	}
	if len(brief.Timeline) < 3 || len(brief.Digests) == 0 {
		t.Fatalf("watchtower timeline=%d digests=%d", len(brief.Timeline), len(brief.Digests))
	}
	foundMatchedNews, foundUnverified, foundDelta := false, false, false
	for _, entry := range brief.Timeline {
		switch entry.Kind {
		case "matched_news":
			if entry.Confidence == "medium" && entry.MatchBasis == "headline_identifier" && len(entry.Identifiers) == 1 && entry.Identifiers[0] == "CVE-2026-54321" && len(entry.Projects) == 1 && entry.Projects[0].ID == project.ID {
				foundMatchedNews = true
			}
		case "unverified_news":
			if entry.Confidence == "unverified" && entry.MatchBasis == "unlinked" && len(entry.Identifiers) == 0 && len(entry.Projects) == 0 {
				foundUnverified = true
			}
		case "advisory_delta":
			if entry.ExternalID == "CVE-2026-54321" && entry.Confidence == "confirmed" && entry.MatchBasis == "exact_identifier" {
				foundDelta = true
			}
		}
	}
	if !foundMatchedNews || !foundUnverified || !foundDelta {
		t.Fatalf("timeline classification missing: matched=%v unverified=%v delta=%v entries=%+v", foundMatchedNews, foundUnverified, foundDelta, brief.Timeline)
	}

	// HTTP handler returns the same brief shape and validates filters.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/watchtower?days=30", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /watchtower = %d: %s", rec.Code, rec.Body.String())
	}
	var httpBrief store.WatchtowerBrief
	if err := json.Unmarshal(rec.Body.Bytes(), &httpBrief); err != nil {
		t.Fatal(err)
	}
	if httpBrief.Summary != brief.Summary || len(httpBrief.Timeline) != len(brief.Timeline) || len(httpBrief.Digests) != len(brief.Digests) {
		t.Fatalf("HTTP brief mismatch: %+v vs %+v", httpBrief.Summary, brief.Summary)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/watchtower?project_id="+project.ID.String(), nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /watchtower project filter = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/watchtower?days=0", nil, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid days = %d", rec.Code)
	}
}
