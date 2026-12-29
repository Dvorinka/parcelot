package intel

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"time"
)

const NewsPrefix = "news-"

var newsSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
var newsID = regexp.MustCompile(`(?i)\b(CVE-[0-9]{4}-[0-9]{4,19}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b`)

// NewsDefinitions accepts only operator-configured public URLs. They are
// displayed to the organization, so credentials and query strings are forbidden.
func NewsDefinitions(raw string) ([]SourceDefinition, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var feeds map[string]string
	if json.Unmarshal([]byte(raw), &feeds) != nil || feeds == nil || len(feeds) > 16 {
		return nil, fmt.Errorf("PARCELOT_INTEL_NEWS_FEEDS must map up to 16 source names to HTTPS URLs")
	}
	defs := make([]SourceDefinition, 0, len(feeds))
	for key, address := range feeds {
		u, err := validateIntelURL(address)
		if err != nil || !newsSlug.MatchString(key) || len(address) > 2048 || u.Scheme != "https" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("PARCELOT_INTEL_NEWS_FEEDS requires lowercase source slugs and public HTTPS URLs without credentials, queries or fragments")
		}
		defs = append(defs, SourceDefinition{Key: NewsPrefix + key, Name: "Security news / " + strings.ReplaceAll(key, "-", " "), UpstreamURL: u.String(), License: "Publisher terms apply", Attribution: u.Hostname(), RedistributionClass: "restricted_review", Transformer: "parcelot-intel-news", NormalizationVersion: 1})
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Key < defs[j].Key })
	return defs, nil
}

type newsEntry struct {
	Title string `xml:"title"`
	Links []struct {
		Rel  string `xml:"rel,attr"`
		Href string `xml:"href,attr"`
		Text string `xml:",chardata"`
	} `xml:"link"`
	PubDate    string `xml:"pubDate"`
	Published  string `xml:"published"`
	Updated    string `xml:"updated"`
	Categories []struct {
		Term string `xml:"term,attr"`
		Text string `xml:",chardata"`
	} `xml:"category"`
}

// ParseNews retains headline metadata only. Never fetch linked articles or
// turn arbitrary article prose into a severity, package or exploitation claim.
func ParseNews(data []byte) ([]Item, string, error) {
	var doc struct {
		XMLName xml.Name
		Items   []newsEntry `xml:"channel>item"`
		Entries []newsEntry `xml:"entry"`
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, "", fmt.Errorf("decode news feed: %w", err)
	}
	if err := dec.Decode(new(struct{})); err != io.EOF {
		return nil, "", fmt.Errorf("unexpected trailing news feed data")
	}
	entries := doc.Items
	switch doc.XMLName.Local {
	case "feed":
		entries = doc.Entries
	case "rss":
	default:
		return nil, "", fmt.Errorf("expected an RSS or Atom news feed")
	}
	if len(entries) == 0 || len(entries) > 2000 {
		return nil, "", fmt.Errorf("news feed must contain 1 to 2000 entries")
	}
	items := make([]Item, 0, len(entries))
	seen := map[string]bool{}
	var latest *time.Time
	for _, e := range entries {
		var link string
		for _, l := range e.Links {
			if l.Rel != "" && l.Rel != "alternate" {
				continue
			}
			href := l.Href
			if href == "" {
				href = l.Text
			}
			if clean, ok := SanitizeEvidenceURL(href); ok {
				link = clean
				break
			}
		}
		title := truncateText(e.Title, 500)
		if link == "" || title == "" {
			return nil, "", fmt.Errorf("news entry needs a title and an HTTP(S) article link")
		}
		if seen[link] {
			continue
		}
		seen[link] = true
		published := parseFlexibleTime(e.Published)
		if t, err := mail.ParseDate(e.PubDate); err == nil {
			utc := t.UTC()
			published = &utc
		}
		modified := parseFlexibleTime(e.Updated)
		if modified == nil {
			modified = published
		}
		latest = updateMaxTime(latest, modified)
		var terms strings.Builder
		terms.WriteString(title)
		for _, cat := range e.Categories {
			terms.WriteString(" " + cat.Term + " " + cat.Text)
		}
		ids := newsID.FindAllString(terms.String(), 65)
		if len(ids) > 64 {
			return nil, "", fmt.Errorf("too many identifiers in news entry")
		}
		for i, id := range ids {
			if strings.EqualFold(id[:4], "GHSA") {
				ids[i] = "GHSA-" + strings.ToLower(id[5:])
			} else {
				ids[i] = strings.ToUpper(id)
			}
		}
		id := fmt.Sprintf("NEWS-%x", sha256.Sum256([]byte(link)))[:37]
		aliases, err := normalizeAliases(id, ids)
		if err != nil {
			return nil, "", err
		}
		raw, digest, err := digestJSON(map[string]any{"title": title, "link": link, "published": published, "updated": modified, "ids": aliases})
		if err != nil {
			return nil, "", err
		}
		items = append(items, Item{ExternalID: id, Aliases: aliases, VulnerabilityName: title, EvidenceURL: link, DateAdded: published, UpstreamModifiedAt: modified, Raw: raw, RawSHA256: digest})
	}
	revision := ""
	if latest != nil {
		revision = latest.UTC().Format(time.RFC3339)
	}
	return items, revision, nil
}
