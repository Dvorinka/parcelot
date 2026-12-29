//go:build dbtest

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestIntelligenceNewsFeedSyncDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	user := seedAuthOrgUser(t, st, ctx, "parcelot-news-feed-1234")

	var failing atomic.Bool
	feed := `<?xml version="1.0"?><rss version="2.0"><channel><item>
		<title>Patch for CVE-2026-54321 released</title>
		<link>https://news.example/story-1</link>
		<description>Vendor advisory references GHSA-abcd-efgh-ijkl.</description>
		<pubDate>Mon, 02 Feb 2026 09:00:00 GMT</pubDate>
	</item></channel></rss>`
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			http.Error(w, "upstream down", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = io.WriteString(w, feed)
	}))
	defer feedSrv.Close()

	key := intel.NewsPrefix + "example"
	server := newCIDBTestServer(t, st)
	server.Cfg.IntelNewsFeeds = []intel.SourceDefinition{{
		Key: key, Name: "Security news / example", UpstreamURL: feedSrv.URL + "/feed.xml",
		License: "Publisher terms apply", Attribution: "news.example",
		RedistributionClass: "restricted_review", Transformer: "parcelot-intel-news", NormalizationVersion: 1,
	}}

	// A newly configured feed must be discovered for an existing organization.
	if err := server.seedMissingIntelligenceSources(ctx); err != nil {
		t.Fatalf("seedMissingIntelligenceSources: %v", err)
	}
	seeded, err := st.IntelligenceSourceByKey(ctx, user.OrgID, key)
	if err != nil || seeded.UpstreamURL != feedSrv.URL+"/feed.xml" || seeded.Status != "idle" {
		t.Fatalf("seeded news source = %+v, err=%v", seeded, err)
	}

	if err := server.performIntelligenceSync(ctx, user.OrgID, key); err != nil {
		t.Fatalf("performIntelligenceSync news: %v", err)
	}
	src, err := st.IntelligenceSourceByKey(ctx, user.OrgID, key)
	if err != nil {
		t.Fatalf("IntelligenceSourceByKey: %v", err)
	}
	if src.Status != "succeeded" || src.ItemCount != 1 || !strings.HasPrefix(src.UpstreamRevision, "2026-02-02") {
		t.Fatalf("news source = %+v", src)
	}
	items, summary, total, err := st.IntelligenceItemsFiltered(ctx, user.OrgID, store.IntelligenceItemsFilter{
		Source: key, Kind: "advisories", Limit: 25,
	})
	if err != nil {
		t.Fatalf("IntelligenceItemsFiltered: %v", err)
	}
	if total != 1 || len(items) != 1 || len(items[0].Aliases) != 2 ||
		items[0].Aliases[0] != "CVE-2026-54321" || items[0].Aliases[1] != "GHSA-abcd-efgh-ijkl" ||
		items[0].EvidenceURL != "https://news.example/story-1" {
		t.Fatalf("news items = %+v (total=%d summary=%+v)", items, total, summary)
	}

	// A failed refresh must preserve the previous mirror and record the error.
	failing.Store(true)
	if err := server.performIntelligenceSync(ctx, user.OrgID, key); err == nil {
		t.Fatal("performIntelligenceSync accepted an upstream 500")
	}
	srcAfter, err := st.IntelligenceSourceByKey(ctx, user.OrgID, key)
	if err != nil {
		t.Fatalf("IntelligenceSourceByKey after failure: %v", err)
	}
	if srcAfter.Status != "failed" || srcAfter.ItemCount != 1 || !strings.Contains(srcAfter.LastError, "500") {
		t.Fatalf("failed news source = %+v", srcAfter)
	}
	itemsAfter, _, totalAfter, err := st.IntelligenceItemsFiltered(ctx, user.OrgID, store.IntelligenceItemsFilter{
		Source: key, Kind: "advisories", Limit: 25,
	})
	if err != nil {
		t.Fatalf("IntelligenceItemsFiltered after failure: %v", err)
	}
	if totalAfter != 1 || len(itemsAfter) != 1 || itemsAfter[0].ExternalID != items[0].ExternalID {
		t.Fatalf("failed refresh replaced the previous mirror: total=%d items=%+v", totalAfter, itemsAfter)
	}
}
