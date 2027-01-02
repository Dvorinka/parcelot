package upgradeconfidence

import (
	"strings"
	"testing"
)

func TestAnalyzeReleaseNotes(t *testing.T) {
	unknown := AnalyzeReleaseNotes("", "", "")
	if unknown.Confidence != "unknown" || unknown.HasBreakingRisk {
		t.Fatalf("expected unknown confidence, got %+v", unknown)
	}

	breaking := AnalyzeReleaseNotes("1.4.0", "2.0.0", "<script>alert(1)</script>\nBREAKING CHANGE: removed legacy auth hook\nBearer sk-1234567890abcdefghijklmnop")
	if !breaking.MajorBump || !breaking.HasBreakingRisk || breaking.Confidence != "high" || len(breaking.BreakingMarkers) != 1 {
		t.Fatalf("expected high-confidence breaking risk, got %+v", breaking)
	}
	if strings.Contains(strings.Join(breaking.BreakingMarkers, " "), "<script>") {
		t.Fatalf("HTML not stripped: %+v", breaking)
	}
}
