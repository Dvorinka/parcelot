package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/malware"
)

func TestScanSecurityCLICombinedMalwareThreatAndCatalogDispatch(t *testing.T) {
	dir := t.TempDir()
	cleanDir := filepath.Join(dir, "clean")
	dirtyDir := filepath.Join(dir, "dirty")
	if err := os.MkdirAll(cleanDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirtyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "app.txt"), []byte("hello https://example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyDir, "dropper.txt"), []byte(malware.EICARTestString()+"\nhttps://c2.evilnet.biz/beacon\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rulesFile := filepath.Join(dir, "rules.yar")
	if err := os.WriteFile(rulesFile, []byte("rule Beacon {\nstrings:\n$a = \"evilnet.biz\"\ncondition:\n$a\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	feedFile := filepath.Join(dir, "iocs.jsonl")
	row, _ := json.Marshal(map[string]any{
		"indicator_type": "domain",
		"value":          "c2.evilnet.biz",
		"confidence":     "high",
		"severity":       "CRITICAL",
		"feed_name":      "fixture-feed",
		"expires_at":     past,
	})
	if err := os.WriteFile(feedFile, append(row, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clean directory returns zero detections.
	out, err := captureStdout(t, func() error {
		return run([]string{"scan", "security", "--rules", rulesFile, "--indicators", feedFile, "--json", cleanDir})
	})
	if err != nil {
		t.Fatalf("clean scan error: %v", err)
	}
	if !strings.Contains(out, `"total_detections": 0`) {
		t.Fatalf("expected 0 detections on clean dir, got %s", out)
	}

	// Dirty directory detects EICAR + YARA rule + expired/stale threat indicator.
	out, err = captureStdout(t, func() error {
		return run([]string{"scan", "security", "--rules", rulesFile, "--indicators", feedFile, "--json", dirtyDir})
	})
	if err != nil {
		t.Fatalf("dirty scan error: %v", err)
	}
	var parsed struct {
		TotalDetections int `json:"total_detections"`
		ThreatStale     int `json:"threat_stale"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("decode combined scan JSON: %v\n%s", err, out)
	}
	if parsed.TotalDetections < 3 || parsed.ThreatStale != 1 {
		t.Fatalf("unexpected detections=%d stale=%d output=%s", parsed.TotalDetections, parsed.ThreatStale, out)
	}

	// Existing catalog command `parcelot scan list --help` still dispatches to catalog help.
	helpOut, err := captureStdout(t, func() error {
		return run([]string{"scan", "list", "--help"})
	})
	if err != nil {
		t.Fatalf("scan list --help error: %v", err)
	}
	if !strings.Contains(helpOut, "scan") {
		t.Fatalf("unexpected scan list --help output: %s", helpOut)
	}
}
