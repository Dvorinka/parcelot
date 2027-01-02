package threatioc

import (
	"strings"
	"testing"
	"time"
)

func TestExtractAndExactMatchWithExpiryAndBenignFilters(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	past := now.Add(-24 * time.Hour)
	future := now.Add(24 * time.Hour)
	badHash := strings.Repeat("f", 64)

	files := map[string][]byte{
		"config.yaml": []byte("endpoint: https://bad-c2.evilnet.biz/beacon\nip: 198.51.100.42\nhash: " + badHash + "\n"),
		"benign.md":   []byte("see https://example.com/docs http://127.0.0.1:8080 10.0.0.5 localhost w3.org spdx.org\n"),
	}
	extracted := ExtractIndicators(files)
	for _, ex := range extracted {
		if ex.Value == "example.com" || ex.Value == "127.0.0.1" || ex.Value == "10.0.0.5" || ex.Value == "localhost" {
			t.Fatalf("benign indicator was not filtered: %+v", ex)
		}
	}

	entries := []IndicatorEntry{
		{ID: "i1", FeedID: "f1", FeedName: "local-feed", License: "CC0", Attribution: "Internal", Type: TypeDomain, Value: "bad-c2.evilnet.biz", Confidence: "high", Severity: "CRITICAL", ExpiresAt: &future},
		{ID: "i2", FeedID: "f1", FeedName: "local-feed", License: "CC0", Attribution: "Internal", Type: TypeIP, Value: "198.51.100.42", Confidence: "medium", Severity: "HIGH", ExpiresAt: &past},
		{ID: "i3", FeedID: "f1", FeedName: "local-feed", License: "CC0", Attribution: "Internal", Type: TypeSHA256, Value: badHash, Confidence: "high", Severity: "HIGH"},
		{ID: "i4", FeedID: "f1", FeedName: "local-feed", License: "CC0", Attribution: "Internal", Type: TypeDomain, Value: "unseen-domain.biz", Confidence: "high", Severity: "HIGH"},
	}

	matches := Match(extracted, entries, now)
	if len(matches) != 3 {
		t.Fatalf("matches = %d, want 3: %+v", len(matches), matches)
	}
	byID := map[string]MatchRecord{}
	for _, m := range matches {
		byID[m.IndicatorID] = m
	}
	if byID["i1"].Stale {
		t.Fatal("fresh indicator i1 marked stale")
	}
	if !byID["i2"].Stale {
		t.Fatal("expired indicator i2 was not marked stale")
	}
	if byID["i3"].Type != TypeSHA256 {
		t.Fatalf("expected sha256 match for i3, got %+v", byID["i3"])
	}
	if _, ok := byID["i4"]; ok {
		t.Fatal("unseen indicator matched")
	}
}
