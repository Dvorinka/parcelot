package intel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNewsDefinitions(t *testing.T) {
	defs, err := NewsDefinitions(`{"the-register":"https://www.theregister.com/security/feed/","bleeping":"https://feeds.example.com/rss"}`)
	if err != nil {
		t.Fatalf("NewsDefinitions: %v", err)
	}
	if len(defs) != 2 || defs[0].Key != "news-bleeping" || defs[1].Key != "news-the-register" {
		t.Fatalf("defs = %+v, want sorted news-bleeping then news-the-register", defs)
	}
	if defs[0].Name != "Security news / bleeping" || defs[0].UpstreamURL != "https://feeds.example.com/rss" ||
		defs[0].Transformer != "parcelot-intel-news" || defs[0].RedistributionClass != "restricted_review" ||
		defs[0].NormalizationVersion != 1 || defs[0].Attribution != "feeds.example.com" {
		t.Fatalf("unexpected news def: %+v", defs[0])
	}

	if empty, err := NewsDefinitions("  "); err != nil || len(empty) != 0 {
		t.Fatalf("empty config = %v, %v; want nil, nil", empty, err)
	}

	tooMany := map[string]string{}
	for i := 0; i < 17; i++ {
		tooMany[string(rune('a'+i))] = "https://example.com/feed"
	}
	tooManyJSON, _ := json.Marshal(tooMany)

	cases := map[string]string{
		"empty object":   `{}`,
		"invalid json":   `not-json`,
		"array":          `["https://example.com/feed"]`,
		"empty url":      `{"feed":""}`,
		"http url":       `{"feed":"http://example.com/feed"}`,
		"query string":   `{"feed":"https://example.com/feed?format=rss"}`,
		"fragment":       `{"feed":"https://example.com/feed#top"}`,
		"credentials":    `{"feed":"https://user:pass@example.com/feed"}`,
		"metadata host":  `{"feed":"https://169.254.169.254/feed"}`,
		"uppercase slug": `{"Feed":"https://example.com/feed"}`,
		"too many feeds": string(tooManyJSON),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewsDefinitions(raw); err == nil {
				t.Fatalf("NewsDefinitions(%s) accepted invalid config", raw)
			}
		})
	}
}

func TestParseNewsRSS(t *testing.T) {
	feed := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>Security News</title>
  <item>
    <title>Critical CVE-2026-12345 flaw in Example</title>
    <link>https://news.example/a?utm_source=rss</link>
    <category domain="ids">ghsa-abcd-efgh-ijkl</category>
    <description><![CDATA[Details mention CVE-2026-12345 again and GHSA-ABCD-EFGH-IJKL.]]></description>
    <pubDate>Mon, 02 Jan 2026 10:00:00 GMT</pubDate>
  </item>
  <item>
    <title>Duplicate article should be skipped</title>
    <link>https://news.example/a?utm_source=rss</link>
  </item>
  <item>
    <title>Second CVE-2025-6789 issue</title>
    <link>https://news.example/b</link>
    <pubDate>Tue, 03 Feb 2026 12:30:00 +0000</pubDate>
  </item>
</channel></rss>`
	items, revision, err := ParseNews([]byte(feed))
	if err != nil {
		t.Fatalf("ParseNews: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2 (duplicate link skipped)", len(items))
	}
	first := items[0]
	if !strings.HasPrefix(first.ExternalID, "NEWS-") || len(first.ExternalID) != 37 {
		t.Fatalf("unexpected external id %q", first.ExternalID)
	}
	if len(first.Aliases) != 2 || first.Aliases[0] != "CVE-2026-12345" || first.Aliases[1] != "GHSA-abcd-efgh-ijkl" {
		t.Fatalf("aliases = %v, want CVE-2026-12345 and GHSA-abcd-efgh-ijkl", first.Aliases)
	}
	if first.EvidenceURL != "https://news.example/a?utm_source=rss" || first.VulnerabilityName != "Critical CVE-2026-12345 flaw in Example" {
		t.Fatalf("unexpected first item: %+v", first)
	}
	if first.DateAdded == nil || first.DateAdded.Format("2006-01-02") != "2026-01-02" {
		t.Fatalf("date_added = %v", first.DateAdded)
	}
	if first.Notes != "" || first.KEVExploited || first.EPSSScore != nil || first.RequiredAction != "" {
		t.Fatalf("news item must not invent severity/action fields: %+v", first)
	}
	if len(first.RawSHA256) != 64 {
		t.Fatalf("raw digest = %q", first.RawSHA256)
	}
	var raw map[string]any
	if err := json.Unmarshal(first.Raw, &raw); err != nil || raw["link"] != first.EvidenceURL {
		t.Fatalf("raw = %s err=%v", first.Raw, err)
	}
	if items[1].Aliases == nil || len(items[1].Aliases) != 1 || items[1].Aliases[0] != "CVE-2025-6789" {
		t.Fatalf("second aliases = %v", items[1].Aliases)
	}
	if revision != "2026-02-03T12:30:00Z" {
		t.Fatalf("revision = %q", revision)
	}

	// Same link must produce the same stable identity across syncs.
	again, _, err := ParseNews([]byte(feed))
	if err != nil || again[0].ExternalID != first.ExternalID {
		t.Fatalf("external id not deterministic: %q vs %q err=%v", again[0].ExternalID, first.ExternalID, err)
	}
}

func TestParseNewsAtom(t *testing.T) {
	feed := "\xef\xbb\xbf" + `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Atom Security</title>
  <entry>
    <title>Patch released for CVE-2026-42424</title>
    <link rel="alternate" href="https://atom.example/patch"/>
    <id>tag:atom.example,2026:patch</id>
    <published>2026-12-29T10:00:00Z</published>
    <updated>2026-12-29T11:00:00Z</updated>
    <summary>Vendor advisory references GHSA-1111-2222-3333.</summary>
    <category term="GHSA-1111-2222-3333"/>
  </entry>
</feed>`
	items, revision, err := ParseNews([]byte(feed))
	if err != nil {
		t.Fatalf("ParseNews Atom: %v", err)
	}
	if len(items) != 1 || items[0].EvidenceURL != "https://atom.example/patch" {
		t.Fatalf("items = %+v", items)
	}
	if len(items[0].Aliases) != 2 || items[0].Aliases[0] != "CVE-2026-42424" || items[0].Aliases[1] != "GHSA-1111-2222-3333" {
		t.Fatalf("aliases = %v", items[0].Aliases)
	}
	if revision != "2026-12-29T11:00:00Z" {
		t.Fatalf("revision = %q", revision)
	}
}

func TestParseNewsRDF(t *testing.T) {
	feed := `<?xml version="1.0"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel><title>RSS 1.0</title></channel>
  <item>
    <title>RSS1 mentions CVE-2026-7777</title>
    <link>https://rdf.example/item</link>
    <dc:date>2026-12-28T08:00:00Z</dc:date>
  </item>
</rdf:RDF>`
	items, revision, err := ParseNews([]byte(feed))
	if err != nil {
		t.Fatalf("ParseNews RDF: %v", err)
	}
	if len(items) != 1 || len(items[0].Aliases) != 1 || items[0].Aliases[0] != "CVE-2026-7777" {
		t.Fatalf("items = %+v", items)
	}
	if revision != "2026-12-28T08:00:00Z" {
		t.Fatalf("revision = %q", revision)
	}
}

func TestParseNewsRejectsMalformedFeeds(t *testing.T) {
	manyIDs := make([]string, 66)
	for i := range manyIDs {
		manyIDs[i] = fmt.Sprintf("CVE-2026-%04d", i)
	}
	cases := map[string]string{
		"empty":             ``,
		"non-feed html":     `<html><body>not a feed</body></html>`,
		"empty rss":         `<rss version="2.0"><channel><title>x</title></channel></rss>`,
		"missing title":     `<rss><channel><item><link>https://example.com/a</link></item></channel></rss>`,
		"missing link":      `<rss><channel><item><title>Headline</title></item></channel></rss>`,
		"javascript link":   `<rss><channel><item><title>Headline</title><link>javascript:alert(1)</link></item></channel></rss>`,
		"credential link":   `<rss><channel><item><title>Headline</title><link>https://user:pass@example.com/a</link></item></channel></rss>`,
		"trailing document": `<rss><channel><item><title>A</title><link>https://example.com/a</link></item></channel></rss><rss/>`,
		"too many ids":      `<rss><channel><item><title>Headline</title><description>` + strings.Join(manyIDs, " ") + `</description><link>https://example.com/a</link></item></channel></rss>`,
	}
	for name, feed := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseNews([]byte(feed)); err == nil {
				t.Fatalf("ParseNews accepted malformed feed %q", name)
			}
		})
	}

	overLimit := &strings.Builder{}
	overLimit.WriteString(`<rss><channel>`)
	for i := 0; i < 2001; i++ {
		overLimit.WriteString(`<item><title>Headline</title><link>https://example.com/`)
		overLimit.WriteString(strings.Repeat("a", 1))
		overLimit.WriteString(`</link></item>`)
	}
	overLimit.WriteString(`</channel></rss>`)
	if _, _, err := ParseNews([]byte(overLimit.String())); err == nil {
		t.Fatal("ParseNews accepted more than 2000 entries")
	}
}
