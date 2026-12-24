package ciscan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCorruptLockfileRecordsCoverageAndFailsGate(t *testing.T) {
	dir := t.TempDir()
	// A malformed Gemfile.lock cannot be parsed as a Bundler lockfile.
	if err := os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte("GEM\n  specs:\n    rack (broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := ScanDirectory(context.Background(), Options{
		Root: dir, Offline: true, FailOn: "high", ScanVulns: true,
	})
	if err != nil {
		t.Fatalf("ScanDirectory: %v", err)
	}
	if rep.Coverage.FilesFailed != 1 || len(rep.Coverage.Failed) != 1 || rep.Coverage.Failed[0].Path != "Gemfile.lock" || rep.Coverage.Failed[0].Kind != "lockfile" {
		t.Fatalf("coverage = %+v, want one failed lockfile Gemfile.lock", rep.Coverage)
	}
	if rep.Gate.Passed || rep.Gate.ExitCode == 0 || !rep.Gate.IncompleteBlocked || rep.Gate.IncompleteFiles != 1 {
		t.Fatalf("gate = %+v, want incomplete failure", rep.Gate)
	}
	md := RenderMarkdownSummary(rep)
	if !strings.Contains(md, "Gemfile.lock") || !strings.Contains(md, "incomplete") {
		t.Fatalf("markdown does not name incomplete file: %s", md)
	}

	// allow_incomplete: true keeps the structured coverage but lets the gate pass.
	if err := os.WriteFile(filepath.Join(dir, ".parcelot.yml"), []byte("allow_incomplete: true\nfail_on: high\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	allowed, err := ScanDirectory(context.Background(), Options{Root: dir, Offline: true, ScanVulns: true})
	if err != nil {
		t.Fatalf("ScanDirectory allow_incomplete: %v", err)
	}
	if allowed.Coverage.FilesFailed != 1 || allowed.Gate.IncompleteBlocked || !allowed.Gate.Passed || allowed.Gate.ExitCode != 0 {
		t.Fatalf("allow_incomplete gate = %+v coverage = %+v, want passing gate with recorded coverage", allowed.Gate, allowed.Coverage)
	}
}

func TestRenderMarkdownSummaryIncludesPostureNotice(t *testing.T) {
	notice := "Latest scan is from branch v1.2.3; posture follows main."
	md := RenderMarkdownSummary(Report{
		Schema:        "parcelot.ciscan.v1",
		Gate:          GateResult{Passed: true},
		PostureNotice: notice,
		Coverage:      Coverage{Failed: []CoverageFile{}, Skipped: []CoverageFile{}},
	})
	if !strings.Contains(md, "- **Posture**: "+notice) {
		t.Fatalf("markdown missing posture notice:\n%s", md)
	}
	raw, err := RenderJSON(Report{Schema: "parcelot.ciscan.v1", PostureNotice: notice, Coverage: Coverage{Failed: []CoverageFile{}, Skipped: []CoverageFile{}}})
	if err != nil || !strings.Contains(string(raw), `"posture_notice": "Latest scan is from branch v1.2.3; posture follows main."`) {
		t.Fatalf("json missing posture notice: err=%v body=%s", err, raw)
	}
}
