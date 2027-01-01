package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/ciscan"
)

func TestCIScanAnnotatesReachabilityByDefault(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/app\n\ngo 1.24\n\nrequire example.com/pkg v1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nimport pkg \"example.com/pkg\"\n\nfunc main() { pkg.Run() }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []any `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "CVE-2026-12345", "modified": "2026-12-05T18:30:00Z"}}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/CVE-2026-12345":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "CVE-2026-12345", "summary": "reachable fixture flaw",
				"database_specific": map[string]any{"severity": "CRITICAL"},
				"affected": []any{map[string]any{
					"package": map[string]string{"ecosystem": "Go", "name": "example.com/pkg"},
					"ranges":  []any{map[string]any{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.0.1"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()
	out := filepath.Join(t.TempDir(), "report.json")
	if err := runCIScan([]string{"--quiet", "--no-secrets", "--no-misconfig", "--osv-url", mockOSV.URL, "--json", out, dir}); err != nil {
		t.Fatalf("runCIScan: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report ciscan.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if strings.Contains(f.PackageName, "example.com/pkg") {
			if f.Reachability != "reachable" || f.ReachabilitySource != "ast-go" || f.Called == nil || !*f.Called {
				t.Fatalf("finding reachability = %q/%q called=%v, want reachable/ast-go true", f.Reachability, f.ReachabilitySource, f.Called)
			}
			verifyCIEvidenceFlags(t, dir, out, mockOSV.URL, f)
			return
		}
	}
	t.Fatalf("expected finding for example.com/pkg, got %+v", report.Findings)
}

func verifyCIEvidenceFlags(t *testing.T, dir, out, url string, f ciscan.Finding) {
	t.Helper()
	trace := filepath.Join(dir, "calls.json")
	if err := os.WriteFile(trace, []byte(`{"finding":{"osv":"CVE-2026-12345","trace":[{"module":"example.com/pkg","version":"v1.0.0","function":"PrivateFunctionName"}]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	doc, err := json.Marshal(map[string]any{"schema": "parcelot.runtime.v1", "observed_at": now.Add(-time.Hour), "expires_at": now.Add(time.Hour), "observations": []any{map[string]any{"purl": f.PackagePURL, "kind": "function", "vulnerability_id": f.VulnerabilityID}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "observed.json"), doc, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runCIScan([]string{"--quiet", "--no-secrets", "--no-misconfig", "--osv-url", url, "--json", out, "--govulncheck", "calls.json", "--runtime-evidence", "observed.json", dir}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	var report ciscan.Report
	if err != nil || json.Unmarshal(raw, &report) != nil || strings.Contains(string(raw), "PrivateFunctionName") {
		t.Fatalf("runtime report: %v", err)
	}
	for _, match := range report.Findings {
		if match.PackagePURL == f.PackagePURL && match.ReachabilityTier == "runtime" {
			obs, ok := match.SourceProvenance["runtime_observation"].(map[string]any)
			if ok && obs["static_tier"] == "symbol" {
				return
			}
		}
	}
	t.Fatalf("missing runtime and symbol tiers: %+v", report.Findings)
}
