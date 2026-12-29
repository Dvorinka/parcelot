package intel

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const (
	newsFeedMaxBytes           = 8 << 20
	newsDiscoveryMaxCandidates = 8
	newsDiscoveryFetchTimeout  = 12 * time.Second
	newsDiscoveryMaxProbes     = 6
)

// NewsItemPreview is a bounded sample of a discovered feed entry.
type NewsItemPreview struct {
	Title       string     `json:"title"`
	Link        string     `json:"link"`
	PublishedAt *time.Time `json:"published_at"`
	Identifiers []string   `json:"identifiers"`
}

// DiscoveredNewsFeed is validated feed metadata returned by discovery and
// inspection without persisting anything.
type DiscoveredNewsFeed struct {
	FeedURL             string            `json:"feed_url"`
	Title               string            `json:"title"`
	SiteURL             string            `json:"site_url"`
	ItemCount           int               `json:"item_count"`
	IdentifierItemCount int               `json:"identifier_item_count"`
	LatestPublishedAt   *time.Time        `json:"latest_published_at"`
	Samples             []NewsItemPreview `json:"samples"`
}

// NewsDiscovery is the result of discovering candidate feeds for one URL.
type NewsDiscovery struct {
	InputURL   string               `json:"input_url"`
	Candidates []DiscoveredNewsFeed `json:"candidates"`
}

func newsFeedHostIsLocal(host string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSuffix(host, ".")), "[]")
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate()
}

// NormalizeNewsFeedURL validates an organization-supplied feed URL. Public
// URLs must use HTTPS without embedded credentials; loopback and private
// network feeds may use HTTP for internal mirrors. Fragments are stripped and
// query strings are preserved because many feeds use them.
func NormalizeNewsFeedURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 {
		return "", fmt.Errorf("feed URL must be 1 to 2048 characters")
	}
	u, err := validateIntelURL(trimmed)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "http" && !newsFeedHostIsLocal(u.Hostname()) {
		return "", fmt.Errorf("feed URL must use HTTPS unless it targets a loopback or private host")
	}
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("feed URL must use HTTP(S)")
	}
	u.Scheme = scheme
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

func inspectNewsFeedData(data []byte, feedURL string) (DiscoveredNewsFeed, error) {
	doc, _, err := decodeNewsFeed(data)
	if err != nil {
		return DiscoveredNewsFeed{}, err
	}
	items, _, err := ParseNews(data)
	if err != nil {
		return DiscoveredNewsFeed{}, err
	}
	title, site := NewsFeedTitleAndSite(doc, feedURL)
	if site == "" {
		if u, err := url.Parse(feedURL); err == nil {
			site = u.Scheme + "://" + u.Host
		}
	}
	review := DiscoveredNewsFeed{
		FeedURL: feedURL, Title: title, SiteURL: site, ItemCount: len(items),
		Samples: make([]NewsItemPreview, 0, 5),
	}
	for i, item := range items {
		if len(item.Aliases) > 0 {
			review.IdentifierItemCount++
		}
		at := item.UpstreamModifiedAt
		if at == nil {
			at = item.DateAdded
		}
		review.LatestPublishedAt = updateMaxTime(review.LatestPublishedAt, at)
		if i < 5 {
			review.Samples = append(review.Samples, NewsItemPreview{
				Title: item.VulnerabilityName, Link: item.EvidenceURL, PublishedAt: at, Identifiers: item.Aliases,
			})
		}
	}
	return review, nil
}

func fetchNewsDocument(ctx context.Context, feedURL string, maxBytes int64) ([]byte, error) {
	headers := map[string]string{
		"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, text/html;q=0.7, */*;q=0.5",
	}
	reqCtx, cancel := context.WithTimeout(ctx, newsDiscoveryFetchTimeout)
	defer cancel()
	data, _, err := FetchWithHeaders(reqCtx, feedURL, maxBytes, headers)
	return data, err
}

// InspectNewsFeedURL fetches and validates one direct RSS/Atom/RDF URL.
func InspectNewsFeedURL(ctx context.Context, rawURL string) (DiscoveredNewsFeed, error) {
	feedURL, err := NormalizeNewsFeedURL(rawURL)
	if err != nil {
		return DiscoveredNewsFeed{}, err
	}
	data, err := fetchNewsDocument(ctx, feedURL, newsFeedMaxBytes)
	if err != nil {
		return DiscoveredNewsFeed{}, fmt.Errorf("fetch news feed: %w", err)
	}
	return inspectNewsFeedData(data, feedURL)
}

func looksLikeHTML(data []byte) bool {
	head := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if len(head) > 2048 {
		head = head[:2048]
	}
	lower := strings.ToLower(string(head))
	return strings.Contains(lower, "<!doctype html") || strings.Contains(lower, "<html")
}

func extractHTMLFeedLinks(data []byte) ([]string, string) {
	tokenizer := html.NewTokenizer(bytes.NewReader(data))
	var links []string
	var baseHref string
	for {
		tt := tokenizer.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, _ := tokenizer.TagName()
		tag := strings.ToLower(string(name))
		if tag != "link" && tag != "base" {
			continue
		}
		attrs := map[string]string{}
		for {
			key, val, more := tokenizer.TagAttr()
			if key != nil {
				attrs[strings.ToLower(string(key))] = string(val)
			}
			if !more {
				break
			}
		}
		if tag == "base" {
			if baseHref == "" && strings.TrimSpace(attrs["href"]) != "" {
				baseHref = strings.TrimSpace(attrs["href"])
			}
			continue
		}
		rel := strings.ToLower(attrs["rel"])
		typ := strings.ToLower(strings.TrimSpace(attrs["type"]))
		href := strings.TrimSpace(attrs["href"])
		if href == "" || !strings.Contains(rel, "alternate") {
			continue
		}
		if !strings.Contains(typ, "rss") && !strings.Contains(typ, "atom") &&
			typ != "application/xml" && typ != "text/xml" {
			continue
		}
		links = append(links, href)
	}
	return links, baseHref
}

func resolveFeedCandidate(base *url.URL, raw string) (string, bool) {
	ref, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	abs := base.ResolveReference(ref)
	normalized, err := NormalizeNewsFeedURL(abs.String())
	if err != nil {
		return "", false
	}
	return normalized, true
}

func newsProbeURLs(input *url.URL) []string {
	origin := input.Scheme + "://" + input.Host
	paths := []string{}
	cleanPath := strings.TrimRight(input.Path, "/")
	if cleanPath != "" && !strings.Contains(cleanPath[strings.LastIndex(cleanPath, "/")+1:], ".") {
		paths = append(paths, cleanPath+"/feed/", cleanPath+"/feed.xml")
	}
	paths = append(paths, "/feed/", "/feed.xml", "/rss.xml", "/atom.xml")
	seen := map[string]bool{}
	out := make([]string, 0, newsDiscoveryMaxProbes)
	for _, path := range paths {
		candidate, err := NormalizeNewsFeedURL(origin + path)
		if err != nil || seen[candidate] {
			continue
		}
		seen[candidate] = true
		out = append(out, candidate)
		if len(out) >= newsDiscoveryMaxProbes {
			break
		}
	}
	return out
}

// DiscoverNewsFeeds fetches a direct feed or an HTML page and returns validated
// RSS/Atom/RDF candidates. It never fetches linked articles.
func DiscoverNewsFeeds(ctx context.Context, rawURL string) (NewsDiscovery, error) {
	normalized, err := NormalizeNewsFeedURL(rawURL)
	if err != nil {
		return NewsDiscovery{}, err
	}
	result := NewsDiscovery{InputURL: normalized, Candidates: []DiscoveredNewsFeed{}}
	data, err := fetchNewsDocument(ctx, normalized, newsFeedMaxBytes)
	if err != nil {
		return NewsDiscovery{}, fmt.Errorf("fetch source URL: %w", err)
	}
	if review, inspectErr := inspectNewsFeedData(data, normalized); inspectErr == nil {
		result.Candidates = append(result.Candidates, review)
		return result, nil
	}
	if !looksLikeHTML(data) {
		return NewsDiscovery{}, fmt.Errorf("URL returned neither a valid RSS/Atom/RDF feed nor an HTML page")
	}
	inputURL, _ := url.Parse(normalized)
	links, baseHref := extractHTMLFeedLinks(data)
	base := inputURL
	if baseHref != "" {
		if parsed, parseErr := url.Parse(baseHref); parseErr == nil {
			base = inputURL.ResolveReference(parsed)
		}
	}
	seen := map[string]bool{}
	addCandidate := func(candidateURL string) bool {
		if seen[candidateURL] || len(result.Candidates) >= newsDiscoveryMaxCandidates {
			return false
		}
		review, inspectErr := InspectNewsFeedURL(ctx, candidateURL)
		if inspectErr != nil {
			return false
		}
		seen[candidateURL] = true
		result.Candidates = append(result.Candidates, review)
		return true
	}
	for _, raw := range links {
		if len(result.Candidates) >= newsDiscoveryMaxCandidates {
			break
		}
		if candidateURL, ok := resolveFeedCandidate(base, raw); ok {
			addCandidate(candidateURL)
		}
	}
	if len(result.Candidates) == 0 {
		for _, probe := range newsProbeURLs(inputURL) {
			if len(result.Candidates) >= 2 {
				break
			}
			addCandidate(probe)
		}
	}
	if len(result.Candidates) == 0 {
		return NewsDiscovery{}, fmt.Errorf("no RSS or Atom feed was found at this URL; paste the direct feed URL instead")
	}
	return result, nil
}
