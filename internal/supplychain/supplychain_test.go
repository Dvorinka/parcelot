package supplychain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

func TestEOLFallbackFlagsOldNode(t *testing.T) {
	now := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	sigs := Evaluate(context.Background(), Input{
		Offline: true, Now: now,
		Files: map[string]string{"package.json": `{"name":"app","engines":{"node":"18.x"}}`},
	})
	found := false
	for _, s := range sigs {
		if s.Kind == KindEOLRuntime && s.IsEOL() {
			found = true
			if s.Severity != "high" {
				t.Errorf("EOL severity = %q, want high", s.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("expected EOL nodejs signal, got %+v", sigs)
	}
}

func TestEOLApproachingAndSupported(t *testing.T) {
	// 2026-02-01 is 89 days before nodejs 20 EOL (2026-04-30): approaching.
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	sigs := Evaluate(context.Background(), Input{
		Offline: true, Now: now,
		Files: map[string]string{".nvmrc": "v20\n"},
	})
	if len(sigs) != 1 || sigs[0].Kind != KindEOLRuntime || sigs[0].IsEOL() {
		t.Fatalf("approaching: %+v", sigs)
	}
	// Supported Go version must not signal.
	sigs = Evaluate(context.Background(), Input{
		Offline: true, Now: now,
		Files: map[string]string{"go.mod": "module example.com/x\n\ngo 1.24\n"},
	})
	if len(sigs) != 0 {
		t.Fatalf("supported go: %+v", sigs)
	}
	// Old Go via go.mod must signal.
	sigs = Evaluate(context.Background(), Input{
		Offline: true, Now: now,
		Files: map[string]string{"go.mod": "module example.com/x\n\ngo 1.21\n"},
	})
	if len(sigs) != 1 || !sigs[0].IsEOL() {
		t.Fatalf("old go: %+v", sigs)
	}
	// Dockerfile python:3.9 is EOL.
	sigs = Evaluate(context.Background(), Input{
		Offline: true, Now: now,
		Files: map[string]string{"Dockerfile": "FROM python:3.9-alpine\n"},
	})
	if len(sigs) != 1 || sigs[0].Detail["product"] != "python" {
		t.Fatalf("docker python: %+v", sigs)
	}
}

func TestInstallScriptSignals(t *testing.T) {
	sigs := Evaluate(context.Background(), Input{
		Offline: true,
		Files: map[string]string{
			"package.json": `{"name":"app","scripts":{"postinstall":"node setup.js","test":"jest"}}`,
		},
	})
	count := 0
	for _, s := range sigs {
		if s.Kind == KindInstallScript {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("install scripts: %+v", sigs)
	}
	sigs = Evaluate(context.Background(), Input{
		Offline: true,
		Files:   map[string]string{"setup.py": "from setuptools import setup\nsetup(cmdclass={'install': X})\n"},
	})
	if len(sigs) != 1 || sigs[0].Kind != KindInstallScript {
		t.Fatalf("setup.py hook: %+v", sigs)
	}
}

func TestTyposquatSignals(t *testing.T) {
	sigs := Evaluate(context.Background(), Input{
		Offline: true,
		Packages: []PackageRef{
			{Name: "lodahs", Ecosystem: "npm", PURL: "pkg:npm/lodahs@1.0.0"},     // transposition of lodash
			{Name: "lodash", Ecosystem: "npm", PURL: "pkg:npm/lodash@1.0.0"},     // exact: no signal
			{Name: "reqeusts", Ecosystem: "pypi", PURL: "pkg:pypi/reqeusts@1.0"}, // transposition of requests
			{Name: "ab", Ecosystem: "npm", PURL: "pkg:npm/ab@1.0.0"},             // too short
			{Name: "github.com/spf13/cobrra", Ecosystem: "golang"},               // cobra typo
		},
	})
	kinds := map[string]bool{}
	for _, s := range sigs {
		if s.Kind == KindTyposquat {
			kinds[s.PackageName] = true
		}
	}
	if !kinds["lodahs"] || !kinds["reqeusts"] || !kinds["github.com/spf13/cobrra"] {
		t.Fatalf("typosquats: %+v", sigs)
	}
	if kinds["lodash"] || kinds["ab"] {
		t.Fatalf("false positives: %+v", sigs)
	}
	if DamerauLevenshtein("lodahs", "lodash") != 1 {
		t.Fatalf("DL distance = %d", DamerauLevenshtein("lodahs", "lodash"))
	}
}

func TestScorecardOptInOnlyAndFailureSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"aggregateScore":8.2,"date":"2026-01-01","checks":[{"name":"Branch-Protection"}]}`))
	}))
	defer srv.Close()
	client := &ScorecardClient{BaseURL: srv.URL, HTTPClient: srv.Client()}

	// Not opted in: client must not be consulted.
	sigs := Evaluate(context.Background(), Input{Offline: true, RepoFullName: "octo/app", ScorecardClient: client})
	for _, s := range sigs {
		if s.Kind == KindScorecard {
			t.Fatalf("scorecard signal without opt-in: %+v", s)
		}
	}
	sigs = Evaluate(context.Background(), Input{
		Offline: true, RepoFullName: "octo/app", IncludeScorecard: true, ScorecardClient: client,
	})
	found := false
	for _, s := range sigs {
		if s.Kind == KindScorecard && s.Detail["score"] == 8.2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("scorecard signal: %+v", sigs)
	}

	// 404 upstream: structured note signal, no error, no panic.
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer notFound.Close()
	sigs = Evaluate(context.Background(), Input{
		Offline: true, RepoFullName: "octo/missing", IncludeScorecard: true,
		ScorecardClient: &ScorecardClient{BaseURL: notFound.URL, HTTPClient: notFound.Client()},
	})
	note := false
	for _, s := range sigs {
		if s.Kind == KindScorecard {
			if n, _ := s.Detail["note"].(string); n != "" {
				note = true
			}
		}
	}
	if !note {
		t.Fatalf("expected scorecard note signal, got %+v", sigs)
	}
}

func TestEOLCustomSourceAndTruthfulFallback(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/api/nodejs.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"cycle":"20","eol":"2026-04-30"}]`))
	}))
	defer srv.Close()

	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	sigs := Evaluate(context.Background(), Input{
		Now:        now,
		EOLBaseURL: srv.URL,
		Files:      map[string]string{".nvmrc": "v20\n"},
	})
	if hits != 1 {
		t.Fatalf("EOL source hits = %d, want 1", hits)
	}
	if len(sigs) != 1 || sigs[0].Kind != KindEOLRuntime {
		t.Fatalf("signals = %+v", sigs)
	}
	if sigs[0].Source == eolSourceFallback {
		t.Fatalf("live source recorded as fallback: %+v", sigs[0])
	}
	if sigs[0].Detail["data_source"] != sigs[0].Source || sigs[0].Detail["offline"] != false {
		t.Fatalf("detail = %+v", sigs[0].Detail)
	}
	if sigs[0].Detail["eol_date"] != "2026-04-30" {
		t.Fatalf("eol_date = %v, want live API value", sigs[0].Detail["eol_date"])
	}

	// Upstream failure falls back to the built-in table and labels it truthfully.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	sigs = Evaluate(context.Background(), Input{
		Now: now, EOLBaseURL: failSrv.URL,
		Files: map[string]string{".nvmrc": "v20\n"},
	})
	if len(sigs) != 1 || sigs[0].Source != eolSourceFallback || sigs[0].Detail["data_source"] != eolSourceFallback {
		t.Fatalf("fallback signals = %+v", sigs)
	}
	if sigs[0].Detail["eol_date"] != "2026-04-30" {
		t.Fatalf("fallback eol_date = %v, want builtin value", sigs[0].Detail["eol_date"])
	}

	// Invalid EOL base URL falls back without making a request.
	before := hits
	sigs = Evaluate(context.Background(), Input{
		Now: now, EOLBaseURL: "http://endoflife.date",
		Files: map[string]string{".nvmrc": "v20\n"},
	})
	if len(sigs) != 1 || sigs[0].Source != eolSourceFallback || hits != before {
		t.Fatalf("invalid URL signals = %+v hits=%d", sigs, hits)
	}
}

func TestEOLOfflineModeNeverCallsSource(t *testing.T) {
	t.Cleanup(func() { egress.Install(false) })
	egress.Install(true)
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`[{"cycle":"20","eol":"2030-01-01"}]`))
	}))
	defer srv.Close()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	sigs := Evaluate(context.Background(), Input{
		Now: now, EOLBaseURL: srv.URL, Offline: false,
		Files: map[string]string{".nvmrc": "v20\n"},
	})
	if hits != 0 {
		t.Fatalf("offline mode called EOL source %d times", hits)
	}
	if len(sigs) != 1 || sigs[0].Source != eolSourceFallback || sigs[0].Detail["offline"] != true {
		t.Fatalf("offline signals = %+v", sigs)
	}
	// Scorecard is also skipped without a request in offline mode.
	scHits := 0
	sc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scHits++
		_, _ = w.Write([]byte(`{"aggregateScore":9.0,"checks":[]}`))
	}))
	defer sc.Close()
	sigs = Evaluate(context.Background(), Input{
		Now: now, Offline: true, RepoFullName: "octo/app", IncludeScorecard: true,
		ScorecardClient: &ScorecardClient{BaseURL: sc.URL, HTTPClient: sc.Client()},
	})
	if scHits != 0 {
		t.Fatalf("offline mode called Scorecard %d times", scHits)
	}
	foundNote := false
	for _, s := range sigs {
		if s.Kind == KindScorecard {
			note, _ := s.Detail["note"].(string)
			if strings.Contains(note, "offline mode") {
				foundNote = true
			}
		}
	}
	if !foundNote {
		t.Fatalf("expected offline scorecard note signal, got %+v", sigs)
	}
}
