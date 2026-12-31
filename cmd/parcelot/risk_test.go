package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRiskAndShieldEventsCLIAliasesUseSameEndpoints(t *testing.T) {
	isolateCLIHelpTest(t)
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/packages/risk":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subject_key": r.URL.Query().Get("subject_key"),
				"signals":     []any{map[string]any{"signal_id": "pkg.malware.feed"}},
				"versions":    []any{}, "repositories": []any{}, "registry": []any{}, "missing": []any{},
				"page": map[string]any{"limit": 200, "offset": 0, "total": 1},
			})
		case "/api/v1/packages/risky":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"packages": []any{map[string]any{"subject_key": "pkg:npm/fixture-risk@1.2.3"}},
				"summary":  map[string]any{"total": 1, "critical": 1, "high": 0, "medium": 0, "low": 0, "unknown": 0},
				"page":     map[string]any{"limit": 50, "offset": 0, "total": 1},
			})
		case "/api/v1/shield/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []any{map[string]any{
					"created_at": "2026-12-31T00:00:00Z", "subject": "pkg:npm/fixture-risk@1.2.3", "action": "shield.decision",
					"metadata": map[string]any{
						"decision": "block", "package_name": "fixture-risk", "package_version": "1.2.3",
						"manager": "npm", "source": "local-feed", "reason": "fixture malicious entry",
					},
				}},
				"summary": map[string]any{"total": 1, "allow": 0, "warn": 0, "block": 1},
				"page":    map[string]any{"limit": 50, "offset": 0, "total": 1},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "fixture-token")

	help, err := captureStdout(t, func() error { return run([]string{"risk", "--help"}) })
	if err != nil || !strings.Contains(help, "parcelot risk package") {
		t.Fatalf("risk help = %q err=%v", help, err)
	}

	out, err := captureStdout(t, func() error {
		return run([]string{"risk", "package", "--subject_key", "pkg:npm/fixture-risk@1.2.3", "--json"})
	})
	if err != nil {
		t.Fatalf("risk package: %v", err)
	}
	if !strings.Contains(out, `"subject_key": "pkg:npm/fixture-risk@1.2.3"`) {
		t.Fatalf("risk package output = %s", out)
	}
	out, err = captureStdout(t, func() error { return run([]string{"risk", "packages", "--json"}) })
	if err != nil || !strings.Contains(out, `"subject_key": "pkg:npm/fixture-risk@1.2.3"`) {
		t.Fatalf("risk packages output = %s err=%v", out, err)
	}
	out, err = captureStdout(t, func() error {
		return run([]string{"shield", "events", "--decision", "block", "--json"})
	})
	if err != nil || !strings.Contains(out, `"block": 1`) || !strings.Contains(out, `"decision": "block"`) {
		t.Fatalf("shield events json = %s err=%v", out, err)
	}
	out, err = captureStdout(t, func() error {
		return run([]string{"shield", "events", "--decision", "block"})
	})
	if err != nil || !strings.Contains(out, "1 blocked") || !strings.Contains(out, "fixture malicious entry") {
		t.Fatalf("shield events text = %q err=%v", out, err)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(paths, "\n")
	for _, want := range []string{
		"/api/v1/packages/risk?subject_key=pkg%3Anpm%2Ffixture-risk%401.2.3",
		"/api/v1/packages/risky?",
		"/api/v1/shield/events?",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("CLI calls missing %q in:\n%s", want, joined)
		}
	}
	if !strings.Contains(joined, "decision=block") {
		t.Fatalf("shield events did not forward decision filter:\n%s", joined)
	}
}
