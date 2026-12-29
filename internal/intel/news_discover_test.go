package intel

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testNewsRSS = `<?xml version="1.0"?><rss version="2.0"><channel>
<title>Example Security News</title>
<link>https://news.example/</link>
<description>Example feed</description>
<item>
  <title>Critical CVE-2026-12345 flaw disclosed</title>
  <link>https://news.example/story-1</link>
  <description>Advisory references GHSA-abcd-efgh-ijkl.</description>
  <pubDate>Mon, 02 Feb 2026 09:00:00 GMT</pubDate>
</item>
</channel></rss>`

func TestNormalizeNewsFeedURL(t *testing.T) {
	valid := map[string]string{
		"public https":   "https://news.example/feed.xml",
		"https query":    "https://news.example/feed?format=rss#top",
		"loopback http":  "http://127.0.0.1:8080/feed.xml",
		"localhost http": "http://localhost:8080/feed.xml",
		"private http":   "http://10.20.30.40/feed.xml",
	}
	for name, raw := range valid {
		t.Run(name, func(t *testing.T) {
			got, err := NormalizeNewsFeedURL(raw)
			if err != nil {
				t.Fatalf("NormalizeNewsFeedURL(%q): %v", raw, err)
			}
			if strings.Contains(got, "#") {
				t.Fatalf("fragment not stripped: %q", got)
			}
		})
	}
	invalid := map[string]string{
		"empty":         "",
		"public http":   "http://news.example/feed.xml",
		"credentials":   "https://user:pass@news.example/feed.xml",
		"metadata host": "https://169.254.169.254/feed.xml",
		"ftp scheme":    "ftp://news.example/feed.xml",
		"relative path": "/feed.xml",
		"oversized url": "https://news.example/" + strings.Repeat("a", 2050),
	}
	for name, raw := range invalid {
		t.Run("reject "+name, func(t *testing.T) {
			if _, err := NormalizeNewsFeedURL(raw); err == nil {
				t.Fatalf("NormalizeNewsFeedURL(%q) accepted invalid URL", raw)
			}
		})
	}
}

func TestDiscoverNewsFeeds(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><head>
			<link rel="alternate" type="application/rss+xml" title="RSS" href="/rss.xml">
			<link rel="alternate" type="application/atom+xml" title="Atom" href="https://127.0.0.1/ignored">
		</head><body>Example news</body></html>`)
	})
	mux.HandleFunc("/rss.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = io.WriteString(w, testNewsRSS)
	})
	mux.HandleFunc("/feed.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = io.WriteString(w, strings.Replace(testNewsRSS, "Example Security News", "Fallback Feed", 1))
	})
	mux.HandleFunc("/no-links", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>No links</title></head><body>No feed links here.</body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx := context.Background()

	// Direct feed URL.
	direct, err := DiscoverNewsFeeds(ctx, srv.URL+"/rss.xml")
	if err != nil {
		t.Fatalf("DiscoverNewsFeeds direct: %v", err)
	}
	if len(direct.Candidates) != 1 {
		t.Fatalf("direct candidates = %+v", direct.Candidates)
	}
	candidate := direct.Candidates[0]
	if candidate.FeedURL != srv.URL+"/rss.xml" || candidate.Title != "Example Security News" ||
		candidate.SiteURL != "https://news.example/" || candidate.ItemCount != 1 ||
		candidate.IdentifierItemCount != 1 || candidate.LatestPublishedAt == nil ||
		len(candidate.Samples) != 1 || len(candidate.Samples[0].Identifiers) != 2 {
		t.Fatalf("unexpected direct candidate: %+v", candidate)
	}

	// HTML page with rel="alternate" feed link.
	htmlResult, err := DiscoverNewsFeeds(ctx, srv.URL+"/")
	if err != nil {
		t.Fatalf("DiscoverNewsFeeds html: %v", err)
	}
	if len(htmlResult.Candidates) != 1 || htmlResult.Candidates[0].FeedURL != srv.URL+"/rss.xml" {
		t.Fatalf("html candidates = %+v", htmlResult.Candidates)
	}

	// HTML page without links falls back to common feed paths.
	probeResult, err := DiscoverNewsFeeds(ctx, srv.URL+"/no-links")
	if err != nil {
		t.Fatalf("DiscoverNewsFeeds probe: %v", err)
	}
	if len(probeResult.Candidates) == 0 {
		t.Fatal("probe fallback returned no candidates")
	}
	if probeResult.Candidates[0].FeedURL != srv.URL+"/feed.xml" {
		t.Fatalf("probe candidate = %+v, want %s/feed.xml", probeResult.Candidates[0], srv.URL)
	}

	// A page without any feed must fail with a helpful error.
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<!doctype html><html><body>Nothing here</body></html>`)
			return
		}
		http.NotFound(w, r)
	}))
	defer empty.Close()
	if _, err := DiscoverNewsFeeds(ctx, empty.URL); err == nil || !strings.Contains(err.Error(), "no RSS or Atom feed") {
		t.Fatalf("DiscoverNewsFeeds no feed error = %v", err)
	}
}

func TestNewsPresetsAreValid(t *testing.T) {
	presets := NewsPresets()
	if len(presets) < 8 {
		t.Fatalf("presets = %d, want at least 8", len(presets))
	}
	seenKey := map[string]bool{}
	seenURL := map[string]bool{}
	for _, preset := range presets {
		if !strings.HasPrefix(preset.Key, NewsPrefix) || !ValidNewsSlug(strings.TrimPrefix(preset.Key, NewsPrefix)) {
			t.Fatalf("invalid preset key %q", preset.Key)
		}
		if seenKey[preset.Key] || seenURL[preset.FeedURL] {
			t.Fatalf("duplicate preset %+v", preset)
		}
		seenKey[preset.Key] = true
		seenURL[preset.FeedURL] = true
		if normalized, err := NormalizeNewsFeedURL(preset.FeedURL); err != nil || normalized != preset.FeedURL {
			t.Fatalf("preset %s feed URL %q invalid: %v (normalized %q)", preset.Key, preset.FeedURL, err, normalized)
		}
		if normalized, err := NormalizeNewsFeedURL(preset.SiteURL); err != nil || normalized != preset.SiteURL {
			t.Fatalf("preset %s site URL %q invalid: %v (normalized %q)", preset.Key, preset.SiteURL, err, normalized)
		}
		if preset.Name == "" || preset.Description == "" {
			t.Fatalf("preset %s missing metadata", preset.Key)
		}
		switch preset.Category {
		case "news", "research", "vendor", "advisory":
		default:
			t.Fatalf("preset %s has invalid category %q", preset.Key, preset.Category)
		}
		if _, ok := NewsPresetByKey(preset.Key); !ok {
			t.Fatalf("NewsPresetByKey(%q) not found", preset.Key)
		}
	}
	if _, ok := NewsPresetByKey("news-missing"); ok {
		t.Fatal("NewsPresetByKey accepted unknown key")
	}
}
