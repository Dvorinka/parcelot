package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanDirNormalizesMultiEngineSARIF(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "ingest", "testdata", "multi-engine.sarif"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "multi-engine.sarif"), raw, 0o600); err != nil {
		t.Fatalf("write fixture copy: %v", err)
	}
	out, err := scanDir(dir)
	if err != nil {
		t.Fatalf("scanDir: %v", err)
	}
	if out.Schema != outputSchema {
		t.Fatalf("schema = %q, want %q", out.Schema, outputSchema)
	}
	if len(out.Findings) != 6 {
		t.Fatalf("findings = %d, want 6", len(out.Findings))
	}
	engines := map[string]bool{}
	var sawImageDigest bool
	for _, f := range out.Findings {
		name, _ := f.SourceProvenance["engine_name"].(string)
		engines[name] = true
		if f.SourceProvenance["engine_version"] == "" || f.SourceProvenance["rule_id"] == "" {
			t.Fatalf("missing provenance on finding %+v", f)
		}
		if d, _ := f.SourceProvenance["image_digest"].(string); d != "" {
			sawImageDigest = true
		}
	}
	for _, want := range []string{"Semgrep OSS", "Gitleaks", "Checkov", "ZAP", "Trivy", "Grype"} {
		if !engines[want] {
			t.Fatalf("missing driver %q in normalized findings", want)
		}
	}
	if !sawImageDigest {
		t.Fatal("expected image_digest provenance on container findings")
	}
}
