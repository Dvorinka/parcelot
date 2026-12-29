package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestExploitationAssessment(t *testing.T) {
	epssHigh := 0.72
	epssLow := 0.02
	def := intel.DefaultSeverityPolicy()
	tests := []struct {
		name  string
		match store.IntelligenceMatch
		want  string
	}{
		{
			name:  "kev takes priority over epss",
			match: store.IntelligenceMatch{KEVExploited: true, MaxEPSS: &epssHigh},
			want:  "observed_exploitation",
		},
		{
			name:  "high epss",
			match: store.IntelligenceMatch{MaxEPSS: &epssHigh},
			want:  "high_probability",
		},
		{
			name:  "low epss",
			match: store.IntelligenceMatch{MaxEPSS: &epssLow},
			want:  "low_modeled_probability",
		},
		{
			name: "advisory corroborated without kev or epss",
			match: store.IntelligenceMatch{
				Signals: json.RawMessage(`[{"source_key":"osv"},{"source_key":"ghsa"},{"source_key":"osv"}]`),
			},
			want: "advisory_corroborated",
		},
		{
			name:  "unscored without signals",
			match: store.IntelligenceMatch{},
			want:  "unscored",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateIntelligenceMatch(def, tc.match)
			if got.ExploitationLikelihood != tc.want || len(got.PriorityExplanation) == 0 || len(got.ScoreBreakdown) == 0 {
				t.Fatalf("evaluateIntelligenceMatch() = %+v, want %q", got, tc.want)
			}
		})
	}
}

func TestActiveIntelligenceDefinitionsIncludesNewsFeeds(t *testing.T) {
	news := intel.SourceDefinition{
		Key: "news-example", Name: "Security news / example", UpstreamURL: "https://example.com/feed",
		Transformer: "parcelot-intel-news", RedistributionClass: "restricted_review", NormalizationVersion: 1,
	}
	s := &Server{Cfg: &config.Config{IntelNewsFeeds: []intel.SourceDefinition{news}}}
	def, ok := s.intelligenceDefinition(news.Key)
	if !ok || def.UpstreamURL != news.UpstreamURL || !isNewsIntelligenceKey(def.Key) {
		t.Fatalf("intelligenceDefinition(%q) = %+v, %v", news.Key, def, ok)
	}
	found := false
	for _, candidate := range s.activeIntelligenceDefinitions() {
		if candidate.Key == news.Key {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("activeIntelligenceDefinitions missing configured news feed")
	}
}

func TestIntelligenceSourcesOutOfDate(t *testing.T) {
	news := intel.SourceDefinition{
		Key: "news-example", Name: "Security news / example", UpstreamURL: "https://example.com/feed",
		License: "Publisher terms apply", Attribution: "example.com", RedistributionClass: "restricted_review",
		Transformer: "parcelot-intel-news", NormalizationVersion: 1,
	}
	s := &Server{Cfg: &config.Config{IntelNewsFeeds: []intel.SourceDefinition{news}}}
	defs := s.activeIntelligenceDefinitions()
	rows := make([]store.IntelligenceSource, 0, len(defs))
	for _, def := range defs {
		rows = append(rows, store.IntelligenceSource{
			Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: def.License,
			Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
	}
	if s.intelligenceSourcesOutOfDate(rows) {
		t.Fatal("matching source rows reported out of date")
	}
	drifted := append([]store.IntelligenceSource(nil), rows...)
	for i := range drifted {
		if drifted[i].Key == news.Key {
			drifted[i].UpstreamURL = "https://example.com/old-feed"
		}
	}
	if !s.intelligenceSourcesOutOfDate(drifted) {
		t.Fatal("drifted source metadata was not detected")
	}
	if !s.intelligenceSourcesOutOfDate(nil) {
		t.Fatal("missing configured source row was not detected")
	}
}

func TestValidateNVDWindowCoverage(t *testing.T) {
	if err := validateNVDWindowCoverage(intel.NVDWindow{Fetched: 125656, TotalResults: 125656, Complete: true}); err != nil {
		t.Fatalf("complete window rejected: %v", err)
	}
	err := validateNVDWindowCoverage(intel.NVDWindow{Fetched: 80000, TotalResults: 125656, Complete: false})
	if err == nil || !strings.Contains(err.Error(), "80000 of 125656") {
		t.Fatalf("partial window error = %v, want explicit coverage failure", err)
	}
}
