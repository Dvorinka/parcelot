package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			return
		}
	}
	t.Fatalf("expected finding for example.com/pkg, got %+v", report.Findings)
}
