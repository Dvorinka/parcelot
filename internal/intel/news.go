package intel

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const NewsPrefix = "news-"

var newsSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
var newsID = regexp.MustCompile(`(?i)\b(CVE-[0-9]{4}-[0-9]{4,19}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b`)

// NewsDefinitions accepts only operator-configured public URLs. They are
// displayed to the organization, so credentials, query strings and fragments
// are forbidden.
func NewsDefinitions(raw string) ([]SourceDefinition, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var feeds map[string]string
	if json.Unmarshal([]byte(raw), &feeds) != nil || len(feeds) == 0 || len(feeds) > 16 {
		return nil, fmt.Errorf("PARCELOT_INTEL_NEWS_FEEDS must map 1 to 16 lowercase source names to HTTPS URLs")
	}
	defs := make([]SourceDefinition, 0, len(feeds))
	for key, address := range feeds {
		u, err := validateIntelURL(address)
		if err != nil || !newsSlug.MatchString(key) || len(address) > 2048 || u.Scheme != "https" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("PARCELOT_INTEL_NEWS_FEEDS requires lowercase source slugs and public HTTPS URLs without credentials, queries or fragments")
		}
		defs = append(defs, SourceDefinition{
			Key: NewsPrefix + key, Name: "Security news / " + strings.ReplaceAll(key, "-", " "),
			UpstreamURL: u.String(), License: "Publisher terms apply", Attribution: u.Hostname(),
			RedistributionClass: "restricted_review", Transformer: "parcelot-intel-news", NormalizationVersion: 1,
			Owner: "Publisher / operator-configured feed", FreshnessSLOHours: 24,
		})
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Key < defs[j].Key })
	return defs, nil
}

// ValidNewsSlug reports whether slug is a safe news source slug (without the
// news- prefix).
func ValidNewsSlug(slug string) bool { return newsSlug.MatchString(slug) }

// NewsSlugFrom derives a bounded lowercase slug from a feed or site name.
func NewsSlugFrom(text string) string {
	var b strings.Builder
	pendingDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(text)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if b.Len() >= 40 {
				break
			}
			if pendingDash && b.Len() > 0 {
				b.WriteByte('-')
				pendingDash = false
			}
			b.WriteRune(r)
			continue
		}
		if b.Len() > 0 {
			pendingDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 40 {
		slug = strings.TrimRight(slug[:40], "-")
	}
	if slug == "" {
		return "feed"
	}
	return slug
}

type newsLink struct {
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
	Href string `xml:"href,attr"`
	Text string `xml:",chardata"`
}

type newsCategory struct {
	Term string `xml:"term,attr"`
	Text string `xml:",chardata"`
}

type newsEntry struct {
	Title       string         `xml:"title"`
	Links       []newsLink     `xml:"link"`
	GUID        string         `xml:"guid"`
	ID          string         `xml:"id"`
	PubDate     string         `xml:"pubDate"`
	Date        string         `xml:"date"`
	Published   string         `xml:"published"`
	Updated     string         `xml:"updated"`
	Summary     string         `xml:"summary"`
	Description string         `xml:"description"`
	Categories  []newsCategory `xml:"category"`
}

type newsFeedDocument struct {
	XMLName xml.Name
	Channel struct {
		Title       string      `xml:"title"`
		Links       []newsLink  `xml:"link"`
		Description string      `xml:"description"`
		Items       []newsEntry `xml:"item"`
	} `xml:"channel"`
	Title    string      `xml:"title"`
	Links    []newsLink  `xml:"link"`
	Subtitle string      `xml:"subtitle"`
	RDFItems []newsEntry `xml:"item"`
	Entries  []newsEntry `xml:"entry"`
}

func decodeNewsFeed(data []byte) (newsFeedDocument, []newsEntry, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var doc newsFeedDocument
	dec := xml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return newsFeedDocument{}, nil, fmt.Errorf("decode news feed: %w", err)
	}
	if err := dec.Decode(new(struct{})); err != io.EOF {
		return newsFeedDocument{}, nil, fmt.Errorf("unexpected trailing news feed data")
	}
	var entries []newsEntry
	switch doc.XMLName.Local {
	case "rss":
		entries = doc.Channel.Items
	case "RDF":
		entries = doc.RDFItems
	case "feed":
		entries = doc.Entries
	default:
		return newsFeedDocument{}, nil, fmt.Errorf("expected an RSS or Atom news feed")
	}
	if len(entries) == 0 || len(entries) > 2000 {
		return newsFeedDocument{}, nil, fmt.Errorf("news feed must contain 1 to 2000 entries")
	}
	return doc, entries, nil
}

// NewsFeedTitleAndSite extracts display metadata from a decoded feed.
func NewsFeedTitleAndSite(doc newsFeedDocument, feedURL string) (string, string) {
	title := truncateText(doc.Title, 200)
	if title == "" {
		title = truncateText(doc.Channel.Title, 200)
	}
	if title == "" {
		if u, err := url.Parse(feedURL); err == nil {
			title = u.Hostname()
		}
	}
	site := ""
	for _, l := range append(append([]newsLink(nil), doc.Links...), doc.Channel.Links...) {
		if l.Rel != "" && l.Rel != "alternate" {
			continue
		}
		href := l.Href
		if href == "" {
			href = l.Text
		}
		if clean, ok := SanitizeEvidenceURL(href); ok {
			site = clean
			break
		}
	}
	return title, site
}

func newsEntryLink(e newsEntry) string {
	for _, l := range e.Links {
		if l.Rel != "" && l.Rel != "alternate" {
			continue
		}
		href := l.Href
		if href == "" {
			href = l.Text
		}
		if clean, ok := SanitizeEvidenceURL(href); ok {
			return clean
		}
	}
	if clean, ok := SanitizeEvidenceURL(e.GUID); ok {
		return clean
	}
	if clean, ok := SanitizeEvidenceURL(e.ID); ok {
		return clean
	}
	return ""
}

func parseNewsTime(values ...string) *time.Time {
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if parsed := parseFlexibleTime(trimmed); parsed != nil {
			return parsed
		}
		if parsed, err := mail.ParseDate(trimmed); err == nil {
			utc := parsed.UTC()
			return &utc
		}
	}
	return nil
}

func normalizeNewsID(id string) string {
	if strings.EqualFold(id[:4], "GHSA") {
		return "GHSA-" + strings.ToLower(id[5:])
	}
	return strings.ToUpper(id)
}

// ParseNews retains headline metadata only. Never fetch linked articles or
// turn arbitrary article prose into a severity, package or exploitation claim:
// explicit CVE/GHSA identifiers in the title, categories, and summary text are
// the only matchable signals extracted.
func ParseNews(data []byte) ([]Item, string, error) {
	_, entries, err := decodeNewsFeed(data)
	if err != nil {
		return nil, "", err
	}
	items := make([]Item, 0, len(entries))
	seen := map[string]bool{}
	var latest *time.Time
	for _, e := range entries {
		link := newsEntryLink(e)
		title := truncateText(e.Title, 500)
		if link == "" || title == "" {
			return nil, "", fmt.Errorf("news entry needs a title and an HTTP(S) article link")
		}
		if seen[link] {
			continue
		}
		seen[link] = true
		published := parseNewsTime(e.Published, e.PubDate, e.Date)
		modified := parseNewsTime(e.Updated)
		if modified == nil {
			modified = published
		}
		latest = updateMaxTime(latest, modified)

		var terms strings.Builder
		terms.WriteString(title)
		for _, cat := range e.Categories {
			terms.WriteString(" " + truncateText(cat.Term, 128) + " " + truncateText(cat.Text, 128))
		}
		terms.WriteString(" " + truncateText(e.Description, 4096))
		terms.WriteString(" " + truncateText(e.Summary, 4096))
		ids := newsID.FindAllString(terms.String(), 65)
		if len(ids) > 64 {
			return nil, "", fmt.Errorf("too many identifiers in news entry")
		}
		for i, id := range ids {
			ids[i] = normalizeNewsID(id)
		}
		sum := sha256.Sum256([]byte(link))
		externalID := fmt.Sprintf("NEWS-%x", sum[:16])
		aliases, err := normalizeAliases(externalID, ids)
		if err != nil {
			return nil, "", err
		}
		raw, digest, err := digestJSON(map[string]any{
			"title": title, "link": link, "published": published, "updated": modified, "ids": aliases,
		})
		if err != nil {
			return nil, "", err
		}
		items = append(items, Item{
			ExternalID: externalID, Aliases: aliases, VulnerabilityName: title,
			EvidenceURL: link, DateAdded: published, UpstreamModifiedAt: modified,
			Raw: raw, RawSHA256: digest,
		})
	}
	revision := ""
	if latest != nil {
		revision = latest.UTC().Format(time.RFC3339)
	}
	return items, revision, nil
}
