//go:build dbtest

package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/intel"
)

func TestSecurityNewsAliasesMatchScanFindingsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "news-match", "active")
	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{{
		VulnerabilityID: "CVE-2026-12345",
		Summary:         "dependency with news coverage",
		Severity:        "HIGH",
		PackagePURL:     "pkg:golang/example.com/mod@v1.0.0",
		PackageName:     "example.com/mod",
		PackageVersion:  "v1.0.0",
		Ecosystem:       "golang",
		SourcePath:      "go.mod",
	}})

	feed := `<rss version="2.0"><channel><item>
		<title>Critical CVE-2026-12345 flaw under active discussion</title>
		<link>https://news.example/story</link>
		<description>Coverage referencing GHSA-abcd-efgh-ijkl.</description>
		<pubDate>Mon, 02 Jan 2026 10:00:00 GMT</pubDate>
	</item></channel></rss>`
	items, _, err := intel.ParseNews([]byte(feed))
	if err != nil {
		t.Fatalf("ParseNews: %v", err)
	}
	src, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: intel.NewsPrefix + "example", Name: "Security news / example",
		UpstreamURL: "https://news.example/feed.xml", License: "Publisher terms apply",
		Attribution: "news.example", RedistributionClass: "restricted_review",
		Transformer: "parcelot-intel-news", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource: %v", err)
	}
	inputs := make([]IntelligenceItemInput, 0, len(items))
	for _, item := range items {
		inputs = append(inputs, IntelligenceItemInput(item))
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, inputs); err != nil {
		t.Fatalf("ReplaceIntelligenceItems: %v", err)
	}
	if err := st.RebuildIntelligenceMatchesForSource(ctx, orgID, src.ID); err != nil {
		t.Fatalf("RebuildIntelligenceMatchesForSource: %v", err)
	}

	matches, summary, total, err := st.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID: &project.ID, EPSSHighThreshold: 0.5, Limit: 10,
	})
	if err != nil {
		t.Fatalf("IntelligenceMatchesFiltered: %v", err)
	}
	if total != 1 || summary.Total != 1 || len(matches) != 1 {
		t.Fatalf("matches total=%d summary=%d len=%d, want 1 news match", total, summary.Total, len(matches))
	}
	if matches[0].VulnerabilityID != "CVE-2026-12345" || matches[0].KEVExploited || matches[0].MaxEPSS != nil {
		t.Fatalf("unexpected match: %+v", matches[0])
	}
	var signals []struct {
		SourceKey  string `json:"source_key"`
		MatchType  string `json:"match_type"`
		Confidence string `json:"confidence"`
		Evidence   string `json:"evidence_url"`
		ExternalID string `json:"external_id"`
	}
	if err := json.Unmarshal(matches[0].Signals, &signals); err != nil {
		t.Fatalf("decode signals: %v (%s)", err, matches[0].Signals)
	}
	if len(signals) != 1 || signals[0].SourceKey != "news-example" || signals[0].MatchType != "alias" ||
		signals[0].Confidence != "exact_alias" || signals[0].Evidence != "https://news.example/story" ||
		!strings.HasPrefix(signals[0].ExternalID, "NEWS-") {
		t.Fatalf("unexpected news signal: %+v", signals)
	}
}
