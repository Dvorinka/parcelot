package api

import (
	"testing"
	"time"
)

func TestFreshnessEntriesExposeOwnerSLOAndStaleAlerts(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour)
	entries := []externalFreshnessEntry{
		freshnessEntry("feed-kev", "CISA KEV", "feed", true, &old, 24*time.Hour, "mirror"),
		freshnessEntry("eol", "endoflife.date", "feed", false, nil, 7*24*time.Hour, "on demand"),
	}
	for _, entry := range entries {
		if entry.Owner == "" || entry.FreshnessSLO == "" || entry.StaleAfterSecs <= 0 {
			t.Fatalf("freshness entry missing owner/SLO: %+v", entry)
		}
	}
	if !entries[0].Stale {
		t.Fatalf("old required feed not stale: %+v", entries[0])
	}
	if entries[1].Stale {
		t.Fatalf("optional never-synced feed should not be stale: %+v", entries[1])
	}
	alerts := freshnessAlerts(entries)
	if len(alerts) != 1 || alerts[0].Key != "feed-kev" || alerts[0].Severity != "warn" || alerts[0].Owner == "" || alerts[0].SLO == "" {
		t.Fatalf("stale alerts = %+v", alerts)
	}
}
