package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/shield"
)

func shieldTestExitCode(err error) int {
	if err == nil {
		return 0
	}
	if exit, ok := err.(*exitError); ok {
		return exit.code
	}
	return -1
}

func writeFakeManager(t *testing.T, dir, name, marker string) {
	t.Helper()
	script := "#!/bin/sh\necho ran > " + marker + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestShieldWrapperE2EBlockWarnAllowOfflineCacheProxyAndAudit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	work := t.TempDir()
	t.Chdir(work)
	binDir := filepath.Join(work, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(work, "npm-ran.txt")
	writeFakeManager(t, binDir, "npm", marker)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PARCELOT_SHIELD_OFFLINE", "")

	feedPath := filepath.Join(work, "malicious-feed.json")
	feedBody, _ := json.Marshal(shield.Feed{Schema: shield.FeedSchema, Items: []shield.FeedItem{{
		Ecosystem: "npm", Name: "evil-package", Version: "1.0.0", ID: "MAL-2026-0001",
		Source: "fixture-feed", License: "CC-BY-4.0", Severity: "critical", Summary: "fixture malicious package",
	}}})
	if err := os.WriteFile(feedPath, feedBody, 0o600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(work, ".parcelot-shield.json")
	policyBody, _ := json.Marshal(map[string]any{
		"schema": shield.PolicySchema, "feeds": []string{feedPath}, "fail_open": false,
	})
	if err := os.WriteFile(policyPath, policyBody, 0o600); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(work, "decision-cache.json")
	cacheKey := filepath.Join(work, "decision-cache-key.pem")
	auditPath := filepath.Join(work, "audit.jsonl")

	var mu sync.Mutex
	events := []map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/packages/risk":
			purl := r.URL.Query().Get("subject_key")
			signals := []map[string]any{}
			switch purl {
			case "pkg:npm/risky-package@1.0.0":
				signals = append(signals, map[string]any{
					"signal_id": "pkg.install-script.present", "severity": "high", "confidence": "high",
					"title": "Install script", "explanation": "fixture package declares an install hook",
				})
			case "pkg:npm/clean-package@1.0.0":
			default:
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"subject_key": purl, "signals": signals})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/shield/events":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			if err := json.Unmarshal(raw, &body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			events = append(events, body)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "fixture-token")

	// 1. Malicious fixture is blocked offline before the package manager runs.
	err := runShield([]string{
		"--policy", policyPath, "--cache", cachePath, "--cache-key", cacheKey,
		"--audit-file", auditPath, "npm", "install", "evil-package@1.0.0",
	})
	if code := shieldTestExitCode(err); code != exitShieldBlocked {
		t.Fatalf("malicious block exit = %d err=%v", code, err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("package manager executed despite malicious block")
	}

	// 2. Risky package warns online and still runs the package manager; audit row is posted.
	if err := runShield([]string{
		"--policy", policyPath, "--cache", cachePath, "--cache-key", cacheKey,
		"--audit-file", auditPath, "--quiet", "npm", "install", "risky-package@1.0.0",
	}); err != nil {
		t.Fatalf("risky warn err=%v", err)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("package manager did not run for warned package")
	}
	_ = os.Remove(marker)

	// 3. Clean package is allowed online and cached.
	if err := runShield([]string{
		"--policy", policyPath, "--cache", cachePath, "--cache-key", cacheKey,
		"--audit-file", auditPath, "--quiet", "npm", "install", "clean-package@1.0.0",
	}); err != nil {
		t.Fatalf("clean allow err=%v", err)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("package manager did not run for clean package")
	}
	_ = os.Remove(marker)
	mu.Lock()
	recorded := append([]map[string]any(nil), events...)
	mu.Unlock()
	if len(recorded) != 3 {
		t.Fatalf("API audit events = %d: %+v", len(recorded), recorded)
	}
	decisions := map[string]bool{}
	for _, ev := range recorded {
		decisions[ev["decision"].(string)] = true
	}
	if !decisions["warn"] || !decisions["allow"] || !decisions["block"] {
		t.Fatalf("recorded audit decisions = %+v", decisions)
	}

	// 4. Offline mode uses the signed decision cache without the API.
	server.Close()
	t.Setenv("PARCELOT_URL", "http://127.0.0.1:1")
	t.Setenv("PARCELOT_TOKEN", "")
	if err := runShield([]string{
		"--policy", policyPath, "--offline", "--cache", cachePath, "--cache-key", cacheKey,
		"--audit-file", auditPath, "--quiet", "npm", "install", "clean-package@1.0.0",
	}); err != nil {
		t.Fatalf("offline cached allow err=%v", err)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("offline cached allow did not run manager")
	}
	_ = os.Remove(marker)
	// Offline uncached fails closed; --fail-open allows explicitly.
	if err := runShield([]string{
		"--policy", policyPath, "--offline", "--cache", cachePath, "--cache-key", cacheKey,
		"--audit-file", auditPath, "npm", "install", "unknown-offline-package@1.0.0",
	}); shieldTestExitCode(err) != exitShieldBlocked {
		t.Fatalf("offline uncached fail-closed exit = %d err=%v", shieldTestExitCode(err), err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("offline fail-closed executed manager")
	}
	if err := runShield([]string{
		"--policy", policyPath, "--offline", "--fail-open", "--cache", cachePath, "--cache-key", cacheKey,
		"--audit-file", auditPath, "--quiet", "npm", "install", "unknown-offline-package@1.0.0",
	}); err != nil {
		t.Fatalf("offline fail-open err=%v", err)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatal("offline fail-open did not execute manager")
	}

	// 5. Local audit JSONL recorded decisions; offline rows never needed the API.
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(lines) < 6 {
		t.Fatalf("local audit lines = %d content=%s", len(lines), auditRaw)
	}
	var firstAudit shield.Event
	if err := json.Unmarshal([]byte(lines[0]), &firstAudit); err != nil {
		t.Fatal(err)
	}
	if firstAudit.Decision != shield.DecisionBlock || firstAudit.Source != "local-feed" || firstAudit.PackageName != "evil-package" {
		t.Fatalf("first audit event = %+v", firstAudit)
	}

	// 6. Local proxy mode writes PATH shims and executable resolution skips them.
	shimDir := filepath.Join(work, "shims")
	if err := runShieldProxy([]string{"--dir", shimDir}); err != nil {
		t.Fatalf("proxy shims: %v", err)
	}
	for _, manager := range []string{"npm", "pip", "cargo", "go", "gem", "composer", "dotnet", "pub"} {
		info, err := os.Stat(filepath.Join(shimDir, manager))
		if err != nil || info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("shim %s missing or not executable: %v", manager, err)
		}
	}
	t.Setenv("PARCELOT_SHIELD_SHIM_DIR", shimDir)
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	resolved, err := shield.ResolveExecutable("npm", "")
	if err != nil {
		t.Fatalf("resolve real npm: %v", err)
	}
	if strings.HasPrefix(resolved, shimDir) {
		t.Fatalf("resolved shim instead of real manager: %s", resolved)
	}
}

func TestShieldWarmDecisionLatencyBudget(t *testing.T) {
	dir := t.TempDir()
	cache := shield.DecisionCache{Path: filepath.Join(dir, "cache.json"), KeyPath: filepath.Join(dir, "key.pem")}
	now := time.Now().UTC()
	purl := "pkg:npm/latency-fixture@1.0.0"
	if err := cache.Save(map[string]shield.CachedDecision{
		purl: {Decision: shield.DecisionAllow, Reason: "cached allow", Source: "api", ObservedAt: now, ExpiresAt: now.Add(time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	pkg := shield.Package{Manager: "npm", Ecosystem: "npm", Name: "latency-fixture", Version: "1.0.0", PURL: purl, Spec: "latency-fixture@1.0.0"}
	const iterations = 200
	durations := make([]time.Duration, 0, iterations)
	for i := 0; i < iterations; i++ {
		start := time.Now()
		gate, err := shield.NewGate(shield.Options{Policy: shield.DefaultPolicy(), Cache: cache, Offline: true, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		decision, err := gate.Decide(t.Context(), pkg)
		durations = append(durations, time.Since(start))
		if err != nil || decision.Decision != shield.DecisionAllow {
			t.Fatalf("decision=%+v err=%v", decision, err)
		}
	}
	for i := 1; i < len(durations); i++ {
		for j := i; j > 0 && durations[j] < durations[j-1]; j-- {
			durations[j], durations[j-1] = durations[j-1], durations[j]
		}
	}
	p50 := durations[len(durations)/2]
	p95 := durations[(len(durations)*95)/100]
	t.Logf("shield file-warm decision latency: p50=%s p95=%s iterations=%d budget_p95=%s", p50, p95, iterations, shield.DecisionBudgetP95)
	if p95 > shield.DecisionBudgetP95 {
		t.Fatalf("decision p95 %s exceeds budget %s", p95, shield.DecisionBudgetP95)
	}
}
