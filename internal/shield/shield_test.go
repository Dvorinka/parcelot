package shield

import (
	"context"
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
)

func TestParseInvocationManagers(t *testing.T) {
	cases := []struct {
		manager string
		args    []string
		ecosys  string
		pkgs    map[string]string
		install bool
	}{
		{"npm", []string{"install", "evil-package@1.2.3", "--save"}, "npm", map[string]string{"evil-package": "1.2.3"}, true},
		{"pnpm", []string{"add", "@scope/pkg@2.0.0"}, "npm", map[string]string{"@scope/pkg": "2.0.0"}, true},
		{"yarn", []string{"add", "left-pad@1.3.0"}, "npm", map[string]string{"left-pad": "1.3.0"}, true},
		{"bun", []string{"install", "zod@3.22.4"}, "npm", map[string]string{"zod": "3.22.4"}, true},
		{"pip", []string{"install", "requests==2.31.0", "-r", "requirements.txt"}, "pypi", map[string]string{"requests": "2.31.0"}, true},
		{"uv", []string{"add", "httpx==0.27.0"}, "pypi", map[string]string{"httpx": "0.27.0"}, true},
		{"poetry", []string{"add", "django==5.0.1"}, "pypi", map[string]string{"django": "5.0.1"}, true},
		{"cargo", []string{"install", "ripgrep@14.1.0"}, "cargo", map[string]string{"ripgrep": "14.1.0"}, true},
		{"go", []string{"get", "github.com/pkg/errors@v0.9.1"}, "golang", map[string]string{"github.com/pkg/errors": "0.9.1"}, true},
		{"gem", []string{"install", "rack", "-v", "3.0.0"}, "gem", map[string]string{"rack": "3.0.0"}, true},
		{"composer", []string{"require", "monolog/monolog:3.5.0"}, "composer", map[string]string{"monolog/monolog": "3.5.0"}, true},
		{"dotnet", []string{"add", "App.csproj", "package", "Newtonsoft.Json", "--version", "13.0.3"}, "nuget", map[string]string{"Newtonsoft.Json": "13.0.3"}, true},
		{"pub", []string{"add", "http:1.2.0"}, "pub", map[string]string{"http": "1.2.0"}, true},
		{"npm", []string{"test"}, "npm", map[string]string{}, false},
	}
	for _, tc := range cases {
		inv := ParseInvocation(tc.manager, tc.args)
		if inv.Ecosystem != tc.ecosys || inv.Install != tc.install {
			t.Fatalf("%s %v: inv=%+v", tc.manager, tc.args, inv)
		}
		if len(inv.Packages) != len(tc.pkgs) {
			t.Fatalf("%s %v: packages=%+v want %v", tc.manager, tc.args, inv.Packages, tc.pkgs)
		}
		for _, pkg := range inv.Packages {
			if tc.pkgs[pkg.Name] != pkg.Version {
				t.Fatalf("%s %v: pkg=%+v want version %q", tc.manager, tc.args, pkg, tc.pkgs[pkg.Name])
			}
			if pkg.PURL == "" {
				t.Fatalf("%s %v: empty purl", tc.manager, tc.args)
			}
		}
	}
}

func TestGateLocalFeedPolicyAndOverride(t *testing.T) {
	dir := t.TempDir()
	feedPath := filepath.Join(dir, "feed.json")
	feed := Feed{Schema: FeedSchema, Items: []FeedItem{{
		Ecosystem: "npm", Name: "evil-package", Version: "1.0.0", ID: "MAL-2026-1",
		Source: "fixture-feed", License: "CC-BY-4.0", Severity: "critical", Summary: "fixture malicious package",
	}}}
	raw, _ := json.Marshal(feed)
	if err := os.WriteFile(feedPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFeed(feedPath)
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy()
	policy.Allow = []string{"pkg:npm/blocked-but-allowed@1.0.0"}
	gate, err := NewGate(Options{Policy: policy, Feeds: []Feed{loaded}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	pkg, _ := newPackage("npm", "npm", "evil-package", "1.0.0", "evil-package@1.0.0")
	decision, err := gate.Decide(context.Background(), pkg)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Decision != DecisionBlock || decision.Source != "local-feed" || len(decision.Signals) != 1 || decision.Signals[0] != "pkg.malware.feed" {
		t.Fatalf("feed decision = %+v", decision)
	}
	allowed, _ := newPackage("npm", "npm", "blocked-but-allowed", "1.0.0", "blocked-but-allowed@1.0.0")
	decision, err = gate.Decide(context.Background(), allowed)
	if err != nil || decision.Decision != DecisionAllow || !decision.Override {
		t.Fatalf("override decision = %+v err=%v", decision, err)
	}
	clean, _ := newPackage("npm", "npm", "clean-pkg", "1.0.0", "clean-pkg@1.0.0")
	decision, _ = gate.Decide(context.Background(), clean)
	if decision.Decision != DecisionBlock {
		t.Fatalf("offline fail-closed clean decision = %+v", decision)
	}
	policy2 := policy
	policy2.FailOpen = true
	gate2, _ := NewGate(Options{Policy: policy2, Offline: true})
	decision, _ = gate2.Decide(context.Background(), clean)
	if decision.Decision != DecisionAllow || decision.Source != "fail-mode" {
		t.Fatalf("offline fail-open clean decision = %+v", decision)
	}
}

func TestGateOnlineAPISignalsCacheOfflineAndAudit(t *testing.T) {
	var mu sync.Mutex
	riskSignals := map[string][]Signal{
		"pkg:npm/evil-package@1.0.0":  {{SignalID: "pkg.malware.feed", Severity: "critical", Confidence: "confirmed", Title: "Malicious feed match", Explanation: "fixture malicious"}},
		"pkg:npm/risky-package@1.0.0": {{SignalID: "pkg.install-script.present", Severity: "high", Confidence: "high", Title: "Install script", Explanation: "fixture install hook"}},
		"pkg:npm/clean-package@1.0.0": {},
	}
	events := []Event{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/packages/risk":
			purl := r.URL.Query().Get("subject_key")
			mu.Lock()
			signals := riskSignals[purl]
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"subject_key": purl, "signals": signals})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/shield/events":
			raw, _ := io.ReadAll(r.Body)
			var ev Event
			if err := json.Unmarshal(raw, &ev); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	dir := t.TempDir()
	cache := DecisionCache{Path: filepath.Join(dir, "cache.json"), KeyPath: filepath.Join(dir, "key.pem")}
	auditFile := filepath.Join(dir, "audit.jsonl")
	gate, err := NewGate(Options{
		Policy: DefaultPolicy(), Cache: cache, BaseURL: server.URL, Token: "fixture-token",
		AuditFile: auditFile, SyncAudit: true, HTTPClient: &http.Client{Timeout: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"evil-package":  DecisionBlock,
		"risky-package": DecisionWarn,
		"clean-package": DecisionAllow,
	}
	for name, wantDecision := range want {
		pkg, _ := newPackage("npm", "npm", name, "1.0.0", name+"@1.0.0")
		decision, err := gate.Decide(context.Background(), pkg)
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != wantDecision || decision.Source != "api" {
			t.Fatalf("%s decision = %+v want %s", name, decision, wantDecision)
		}
		if err := gate.RecordAudit(context.Background(), Event{
			Manager: "npm", Ecosystem: pkg.Ecosystem, PackageName: pkg.Name, PackageVersion: pkg.Version,
			PURL: pkg.PURL, Decision: decision.Decision, Reason: decision.Reason, Signals: decision.Signals, Source: decision.Source,
		}); err != nil {
			t.Fatalf("record audit: %v", err)
		}
	}
	mu.Lock()
	eventCount := len(events)
	mu.Unlock()
	if eventCount != 3 {
		t.Fatalf("remote audit events = %d", eventCount)
	}
	localAudit, err := os.ReadFile(auditFile)
	if err != nil || strings.Count(string(localAudit), "\n") != 3 {
		t.Fatalf("local audit = %q err=%v", localAudit, err)
	}

	// Cache file is signed and detects tampering.
	if _, err := cache.Load(time.Now()); err != nil {
		t.Fatalf("cache load: %v", err)
	}
	rawCache, _ := os.ReadFile(cache.Path)
	tamperedCache := []byte(strings.Replace(string(rawCache), `"schema": "parcelot.shield.cache.v1"`, `"schema": "parcelot.shield.cache.v1"`, 1))
	sigIndex := strings.Index(string(tamperedCache), `"signature": "`)
	if sigIndex < 0 {
		t.Fatal("cache file has no signature field")
	}
	flipAt := sigIndex + len(`"signature": "`)
	if tamperedCache[flipAt] == 'A' {
		tamperedCache[flipAt] = 'B'
	} else {
		tamperedCache[flipAt] = 'A'
	}
	if err := os.WriteFile(cache.Path, tamperedCache, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Load(time.Now()); err == nil {
		t.Fatal("tampered cache signature accepted")
	}

	// Rebuild a valid cache, then prove offline decisions use it and never call API.
	_ = os.Remove(cache.Path)
	onlineGate, _ := NewGate(Options{Policy: DefaultPolicy(), Cache: cache, BaseURL: server.URL, Token: "fixture-token"})
	for name := range want {
		pkg, _ := newPackage("npm", "npm", name, "1.0.0", name+"@1.0.0")
		if _, err := onlineGate.Decide(context.Background(), pkg); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	before := len(events)
	mu.Unlock()
	offlineGate, _ := NewGate(Options{Policy: DefaultPolicy(), Cache: cache, BaseURL: "http://127.0.0.1:1", Token: "fixture-token", Offline: true})
	for name, wantDecision := range want {
		pkg, _ := newPackage("npm", "npm", name, "1.0.0", name+"@1.0.0")
		decision, err := offlineGate.Decide(context.Background(), pkg)
		if err != nil {
			t.Fatal(err)
		}
		if decision.Decision != wantDecision || decision.Source != "cache" {
			t.Fatalf("offline %s decision = %+v want %s from cache", name, decision, wantDecision)
		}
	}
	mu.Lock()
	after := len(events)
	mu.Unlock()
	if after != before {
		t.Fatal("offline decisions contacted the API")
	}
	unknown, _ := newPackage("npm", "npm", "unknown-package", "1.0.0", "unknown-package@1.0.0")
	decision, _ := offlineGate.Decide(context.Background(), unknown)
	if decision.Decision != DecisionBlock || !strings.Contains(decision.Reason, "offline") {
		t.Fatalf("offline unknown decision = %+v", decision)
	}
}

func TestWarmCacheDecisionLatencyBudget(t *testing.T) {
	dir := t.TempDir()
	cache := DecisionCache{Path: filepath.Join(dir, "cache.json"), KeyPath: filepath.Join(dir, "key.pem")}
	priv, err := cache.EnsureKey()
	if err != nil {
		t.Fatal(err)
	}
	_ = priv
	pkg, _ := newPackage("npm", "npm", "clean-package", "1.0.0", "clean-package@1.0.0")
	now := time.Now().UTC()
	if err := cache.Save(map[string]CachedDecision{
		pkg.PURL: {Decision: DecisionAllow, Reason: "cached allow", Source: "api", ObservedAt: now, ExpiresAt: now.Add(time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate(Options{Policy: DefaultPolicy(), Cache: cache, Offline: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// Warm the in-process cache once.
	if d, err := gate.Decide(context.Background(), pkg); err != nil || d.Decision != DecisionAllow {
		t.Fatalf("warm decision = %+v err=%v", d, err)
	}
	const iterations = 500
	durations := make([]time.Duration, 0, iterations)
	for i := 0; i < iterations; i++ {
		start := time.Now()
		decision, err := gate.Decide(context.Background(), pkg)
		durations = append(durations, time.Since(start))
		if err != nil || decision.Decision != DecisionAllow {
			t.Fatalf("decision = %+v err=%v", decision, err)
		}
	}
	sortDurations(durations)
	p50 := durations[len(durations)/2]
	p95 := durations[(len(durations)*95)/100]
	t.Logf("shield warm-cache decision latency: p50=%s p95=%s iterations=%d budget_p95=%s", p50, p95, iterations, DecisionBudgetP95)
	if p95 > DecisionBudgetP95 {
		t.Fatalf("warm-cache decision p95 %s exceeds budget %s", p95, DecisionBudgetP95)
	}
}

func sortDurations(values []time.Duration) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
