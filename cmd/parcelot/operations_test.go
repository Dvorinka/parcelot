package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = w
	type readResult struct {
		data string
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		data, readErr := io.ReadAll(r)
		done <- readResult{data: string(data), err: readErr}
	}()
	var fnErr error
	func() {
		defer func() {
			_ = w.Close()
			os.Stdout = original
		}()
		fnErr = fn()
	}()
	res := <-done
	_ = r.Close()
	if res.err != nil {
		t.Fatal(res.err)
	}
	return res.data, fnErr
}

func TestCLIReadOperationJSONAndStableFields(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotQuery, gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath, gotQuery, gotAuth = r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = os.Stdout.WriteString("")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"scan_requests":[{"id":"550e8400-e29b-41d4-a716-446655440000","status":"succeeded"}],"page":{"limit":5,"offset":0,"total":1}}`))
	}))
	defer server.Close()
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "test-token")
	t.Setenv("PARCELOT_PROFILE", "")
	out, err := captureStdout(t, func() error {
		return run([]string{"scan", "list", "--limit", "5", "--json"})
	})
	if err != nil {
		t.Fatalf("scan list failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/api/v1/scan-requests" || !strings.Contains(gotQuery, "limit=5") || gotAuth != "Bearer test-token" {
		t.Fatalf("request = %s %s auth=%q", gotPath, gotQuery, gotAuth)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("--json output is not JSON: %v: %q", err, out)
	}
	if decoded["scan_requests"] == nil || decoded["page"] == nil {
		t.Fatalf("stable fields missing: %#v", decoded)
	}
}

func TestCLIFindingsTriageFlagsQueryAndIncludeRangeAssessmentFields(t *testing.T) {
	var mu sync.Mutex
	var gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotQuery = r.URL.RawQuery
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"findings":[{"vulnerability_id":"GHSA-test","range_evaluation":"not_affected_semver_range","assessment_state":"","active":false}],"summary":{"total":0,"not_affected":1},"page":{"limit":100,"offset":0,"total":0}}`))
	}))
	defer server.Close()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "read-token")
	t.Setenv("PARCELOT_PROFILE", "")
	id := "550e8400-e29b-41d4-a716-446655440000"
	out, err := captureStdout(t, func() error {
		return run([]string{
			"findings", "--project", id, "--include-suppressed",
			"--range-evaluation", "not_affected_semver_range", "--assessment-state", "unassessed",
			"--unassessed", "--limit", "10",
		})
	})
	if err != nil {
		t.Fatalf("findings flags failed: %v", err)
	}
	mu.Lock()
	query := gotQuery
	mu.Unlock()
	for _, want := range []string{
		"project_id=" + id,
		"include_suppressed=true",
		"range_evaluation=not_affected_semver_range",
		"assessment_state=unassessed",
		"unassessed=true",
		"limit=10",
	} {
		if !strings.Contains(query, want) {
			t.Fatalf("query %q missing %q", query, want)
		}
	}
	for _, want := range []string{"range_evaluation", "assessment_state", "active"} {
		if !strings.Contains(out, want) {
			t.Fatalf("findings output missing %q: %s", want, out)
		}
	}
}

func TestCLIDestructiveRequiresYesAndSupportsDryRun(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	var bodySeen string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1024)
		n, _ := r.Body.Read(buf)
		mu.Lock()
		hits++
		bodySeen = string(buf[:n])
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"scan_request":{"id":"550e8400-e29b-41d4-a716-446655440000","status":"cancelled"}}`))
	}))
	defer server.Close()
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "write-token")
	t.Setenv("PARCELOT_PROFILE", "")
	id := "550e8400-e29b-41d4-a716-446655440000"

	err := run([]string{"scan", "cancel", id})
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitConfirmation {
		t.Fatalf("cancel without --yes error = %v, want exit 5", err)
	}
	if !strings.Contains(err.Error(), "--yes") || !strings.Contains(err.Error(), "--dry-run") {
		t.Fatalf("destructive error should suggest --yes/--dry-run: %q", err.Error())
	}
	if hits != 0 {
		t.Fatalf("unconfirmed cancel hit server %d times", hits)
	}
	out, err := captureStdout(t, func() error { return run([]string{"scan", "cancel", id, "--dry-run"}) })
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if hits != 0 || !strings.Contains(out, `"dry_run": true`) || !strings.Contains(out, "/api/v1/scan-requests/"+id+"/cancel") {
		t.Fatalf("dry-run preview incorrect: hits=%d out=%s", hits, out)
	}
	if _, err := captureStdout(t, func() error {
		return run([]string{"scan", "cancel", id, "--yes", "--body", `{"reason":"operator cancelled"}`})
	}); err != nil {
		t.Fatalf("confirmed cancel failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 || !strings.Contains(bodySeen, "operator cancelled") {
		t.Fatalf("confirmed cancel hits=%d body=%q", hits, bodySeen)
	}
}

func TestCLIExternalSideEffectOperationsRequireYesAndPreview(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "write-token")
	t.Setenv("PARCELOT_PROFILE", "")
	id := "550e8400-e29b-41d4-a716-446655440000"
	bundle := filepath.Join(t.TempDir(), "bundle.tgz")
	if err := os.WriteFile(bundle, []byte("test bundle placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		path string
	}{
		{"queue AI project draft", []string{"ai", "explain", id, "--provider_id", id, "--use_case", "pr_draft"}, "/api/v1/projects/" + id + "/ai-analyses"},
		{"open security PR", []string{"project", "automation-open-pr", id}, "/api/v1/projects/" + id + "/automation/open-pr"},
		{"open security issue", []string{"project", "automation-open-issue", id}, "/api/v1/projects/" + id + "/automation/open-issue"},
		{"send notification digest", []string{"notification", "digest"}, "/api/v1/notifications/digest"},
		{"evaluate notification alerts", []string{"notification", "evaluate"}, "/api/v1/notifications/evaluate-alerts"},
		{"publish commit status", []string{"project", "automation-commit-status", id, "--commit_sha", strings.Repeat("a", 40), "--state", "success"}, "/api/v1/projects/" + id + "/automation/commit-status"},
		{"publish project gate", []string{"project-policy", "publish-gate", id}, "/api/v1/projects/" + id + "/policy/publish-gate"},
		{"apply all automation policies", []string{"automation", "apply-all"}, "/api/v1/automation/policies/apply-all"},
		{"consolidate portfolio sprawl", []string{"update", "consolidate", "--ecosystem", "npm", "--package_name", "lodash", "--target_version", "2.0.0"}, "/api/v1/updates/portfolio/consolidate"},
		{"create portfolio update campaign", []string{"update", "campaign-create"}, "/api/v1/updates/portfolio/plan"},
		{"import airgap bundle", []string{"airgap", "remote-import", "--bundle", bundle, "--public_key_pem", "-----BEGIN PUBLIC KEY-----"}, "/api/v1/airgap/import"},
		{"bootstrap OSV mirror", []string{"intelligence", "osv-bootstrap"}, "/api/v1/intelligence/osv-mirror/bootstrap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := run(tc.args)
			var exit *exitError
			if !errors.As(err, &exit) || exit.code != exitConfirmation {
				t.Fatalf("%v without --yes error = %v, want exit 5", tc.args, err)
			}
			if !strings.Contains(err.Error(), "--yes") || !strings.Contains(err.Error(), "--dry-run") {
				t.Fatalf("%s refusal should suggest --yes/--dry-run: %q", tc.name, err.Error())
			}
			out, err := captureStdout(t, func() error { return run(append(append([]string{}, tc.args...), "--dry-run")) })
			if err != nil {
				t.Fatalf("%s dry-run failed: %v", tc.name, err)
			}
			if !strings.Contains(out, `"dry_run": true`) || !strings.Contains(out, tc.path) {
				t.Fatalf("%s dry-run preview incorrect: %s", tc.name, out)
			}
		})
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatalf("unconfirmed or dry-run side-effect operations hit server %d times", hits)
	}
}

func TestCLIWriteDryRunPreviewAndValidationExitCodes(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer server.Close()
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "write-token")
	id := "550e8400-e29b-41d4-a716-446655440000"
	out, err := captureStdout(t, func() error {
		return run([]string{"scan", "start", id, "--scan_type", "dependency-vulnerabilities", "--dry-run"})
	})
	if err != nil || hits != 0 || !strings.Contains(out, "/api/v1/projects/"+id+"/scans") {
		t.Fatalf("scan start dry-run = out=%s hits=%d err=%v", out, hits, err)
	}
	err = run([]string{"scan", "start", id, "--scan_type", "not-a-scan-type", "--dry-run"})
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitUsage || !strings.Contains(err.Error(), "must be one of") {
		t.Fatalf("invalid enum error = %v", err)
	}
	err = run([]string{"scan", "bogus-verb"})
	if !errors.As(err, &exit) || exit.code != exitUsage || !strings.Contains(err.Error(), "available verbs") {
		t.Fatalf("unknown verb error = %v", err)
	}
}

func TestCLIAuthErrorActionableExitCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"insufficient_scope","message":"API token requires the write scope"}}`))
	}))
	defer server.Close()
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "read-token")
	err := run([]string{"scan", "start", "550e8400-e29b-41d4-a716-446655440000"})
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitAuth || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("scope error = %v, want exit 3 actionable", err)
	}
}

func TestCLICompletionShells(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		out, err := captureStdout(t, func() error { return runCompletion([]string{shell}) })
		if err != nil {
			t.Fatalf("%s completion: %v", shell, err)
		}
		for _, want := range []string{"scan", "project", "finding", "connect"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s completion missing %q: %s", shell, want, out)
			}
		}
	}
	if _, err := captureStdout(t, func() error { return runCompletion([]string{"powershell"}) }); err == nil {
		t.Fatal("unsupported shell should fail")
	}
}

func TestCLIProfilesManageMultipleServersAndHideTokens(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PARCELOT_PROFILE", "")
	t.Setenv("PARCELOT_URL", "")
	t.Setenv("PARCELOT_TOKEN", "")
	if err := saveProfileConfig("work", "https://work.example", "work-secret"); err != nil {
		t.Fatal(err)
	}
	if err := saveProfileConfig("prod", "https://prod.example", "prod-secret"); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return runProfile([]string{"list", "--json"}) })
	if err != nil {
		t.Fatalf("profile list: %v", err)
	}
	if !strings.Contains(out, `"name": "work"`) || !strings.Contains(out, `"name": "prod"`) || strings.Contains(out, "secret") {
		t.Fatalf("profile list JSON leaked token or missed profiles: %s", out)
	}
	if _, err := captureStdout(t, func() error { return runProfile([]string{"use", "work"}) }); err != nil {
		t.Fatalf("profile use: %v", err)
	}
	selected := resolveClient("", "", "")
	if selected.base != "https://work.example" || selected.token != "work-secret" {
		t.Fatalf("selected profile = (%q, %q)", selected.base, selected.token)
	}
	out, err = captureStdout(t, func() error { return runProfile([]string{"show"}) })
	if err != nil || strings.Contains(out, "work-secret") || !strings.Contains(out, "hidden") {
		t.Fatalf("profile show leaked token: out=%q err=%v", out, err)
	}
	if _, err := captureStdout(t, func() error { return runProfile([]string{"delete", "prod"}) }); err != nil {
		t.Fatalf("profile delete: %v", err)
	}
	if _, err := captureStdout(t, func() error { return runProfile([]string{"show", "prod"}) }); err == nil {
		t.Fatal("show deleted profile should fail")
	}
}

func TestCLIMCPInstallAllClientsPreservesConfigAndPreviews(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PARCELOT_URL", "")
	t.Setenv("PARCELOT_TOKEN", "")
	t.Setenv("PARCELOT_PROFILE", "")
	jsonClients := []struct {
		client string
		seed   string
		check  func(map[string]any) bool
	}{
		{"claude", `{"mcpServers":{"other":{"command":"x"}},"theme":"dark"}`, func(doc map[string]any) bool {
			servers := doc["mcpServers"].(map[string]any)
			return doc["theme"] == "dark" && servers["other"] != nil && servers["parcelot"] != nil
		}},
		{"cursor", `{"mcpServers":{"other":{"command":"x"}}}`, func(doc map[string]any) bool {
			servers := doc["mcpServers"].(map[string]any)
			return servers["other"] != nil && servers["parcelot"] != nil
		}},
		{"opencode", `{"mcp":{"other":{"command":"x"}},"theme":"x"}`, func(doc map[string]any) bool {
			servers := doc["mcp"].(map[string]any)
			return doc["theme"] == "x" && servers["other"] != nil && servers["parcelot"] != nil
		}},
		{"vscode", `{"servers":{"other":{"command":"x"}},"inputs":[]}`, func(doc map[string]any) bool {
			servers := doc["servers"].(map[string]any)
			return doc["inputs"] != nil && servers["other"] != nil && servers["parcelot"] != nil
		}},
	}
	for _, tc := range jsonClients {
		t.Run(tc.client, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := captureStdout(t, func() error {
				return run([]string{"mcp", "install", tc.client, "--server", "https://parcelot.example", "--config", path, "--dry-run"})
			})
			if err != nil {
				t.Fatalf("dry-run install: %v", err)
			}
			if !strings.Contains(out, "--- existing") || !strings.Contains(out, "+") {
				t.Fatalf("install did not show diff preview: %s", out)
			}
			afterDry, _ := os.ReadFile(path)
			if string(afterDry) != tc.seed {
				t.Fatal("--dry-run modified config")
			}
			if _, err := captureStdout(t, func() error {
				return run([]string{"mcp", "install", tc.client, "--server", "https://parcelot.example", "--config", path})
			}); err != nil {
				t.Fatalf("install: %v", err)
			}
			raw, _ := os.ReadFile(path)
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("written config invalid JSON: %v: %s", err, raw)
			}
			if !tc.check(doc) {
				t.Fatalf("existing config not preserved or parcelot missing: %s", raw)
			}
			if !strings.Contains(string(raw), "PARCELOT_TOKEN") || strings.Contains(string(raw), "PARCELOT_TOKEN=") {
				t.Fatalf("config should reference env placeholder, never embed token: %s", raw)
			}
		})
	}

	t.Run("codex toml", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.toml")
		seed := "# keep this comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other\"\n"
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := captureStdout(t, func() error {
			return run([]string{"mcp", "install", "codex", "--server", "https://parcelot.example", "--config", path})
		}); err != nil {
			t.Fatalf("codex install: %v", err)
		}
		raw, _ := os.ReadFile(path)
		text := string(raw)
		for _, want := range []string{"# keep this comment", `model = "gpt-5"`, "[mcp_servers.other]", `command = "other"`, "[mcp_servers.parcelot]", `PARCELOT_SERVER = "https://parcelot.example"`, "${PARCELOT_TOKEN}"} {
			if !strings.Contains(text, want) {
				t.Fatalf("codex config missing %q:\n%s", want, text)
			}
		}
		out, err := captureStdout(t, func() error {
			return run([]string{"mcp", "install", "codex", "--server", "https://parcelot.example", "--config", path})
		})
		if err != nil || !strings.Contains(out, "already configured") {
			t.Fatalf("idempotent codex install = %q err=%v", out, err)
		}
	})

	t.Run("http transport", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "mcp.json")
		if _, err := captureStdout(t, func() error {
			return run([]string{"mcp", "install", "claude", "--server", "https://parcelot.example", "--config", path, "--http"})
		}); err != nil {
			t.Fatalf("http install: %v", err)
		}
		raw, _ := os.ReadFile(path)
		if !strings.Contains(string(raw), `"url": "https://parcelot.example/api/v1/mcp"`) || !strings.Contains(string(raw), "Authorization") {
			t.Fatalf("http config wrong: %s", raw)
		}
		err := run([]string{"mcp", "install", "codex", "--config", filepath.Join(t.TempDir(), "c.toml"), "--http"})
		var exit *exitError
		if !errors.As(err, &exit) || exit.code != exitUsage {
			t.Fatalf("codex --http error = %v", err)
		}
	})
}

func TestCLIDoctorHealthyAndAuthFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/readyz":
			_, _ = w.Write([]byte(`{"ok":true,"database":"ok"}`))
		case "/api/v1/auth/me":
			if r.Header.Get("Authorization") != "Bearer doctor-token" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthenticated","message":"authentication required"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"user":{"id":"550e8400-e29b-41d4-a716-446655440000","org_id":"550e8400-e29b-41d4-a716-446655440001","email":"admin@parcelot.local","name":"Admin","role":"owner"}}`))
		case "/api/v1/auth/tokens":
			_, _ = w.Write([]byte(`{"tokens":[{"name":"agent","scopes":["read","agent:write"],"revoked_at":null}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PARCELOT_PROFILE", "")
	t.Setenv("PARCELOT_URL", server.URL)
	t.Setenv("PARCELOT_TOKEN", "doctor-token")
	out, err := captureStdout(t, func() error { return run([]string{"doctor", "--json"}) })
	if err != nil {
		t.Fatalf("healthy doctor failed: %v out=%s", err, out)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil || report["ok"] != true {
		t.Fatalf("doctor JSON report incorrect: %v %s", err, out)
	}
	if strings.Contains(out, "doctor-token") {
		t.Fatalf("doctor leaked token: %s", out)
	}
	t.Setenv("PARCELOT_TOKEN", "")
	err = run([]string{"doctor", "--json"})
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != exitAuth {
		t.Fatalf("doctor missing token error = %v, want exit 3", err)
	}
}

func TestCLIHasNoTokenValueFlag(t *testing.T) {
	// Token values are accepted only from profile config, env or stdin.
	for _, source := range []struct{ name, body string }{{"connect.go", ""}, {"ci.go", ""}, {"operations.go", ""}} {
		raw, err := os.ReadFile(source.name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.Contains(text, `fs.String("token"`) || strings.Contains(text, `fs.StringVar(&opts.token, "token"`) {
			t.Fatalf("%s still accepts a --token argument", source.name)
		}
	}
}

func TestAIKeyPreview(t *testing.T) {
	out, err := captureStdout(t, func() error {
		return run([]string{"ai", "provider-update", "550e8400-e29b-41d4-a716-446655440000", "--body", `{"api_key":"fixture-value"}`, "--dry-run"})
	})
	if err != nil || strings.Contains(out, "fixture-value") || !strings.Contains(out, "[redacted]") {
		t.Fatalf("expected redacted key, err=%v", err)
	}
}

func TestRuntimeSettingsPreview(t *testing.T) {
	t.Setenv("PARCELOT_URL", "http://127.0.0.1:1")
	t.Setenv("PARCELOT_TOKEN", "test-token")
	out, err := captureStdout(t, func() error {
		return run([]string{"settings", "set", "--values", `{"intel.nvd.api.key":"private-fixture","sentry.dsn":"private-fixture","otel.exporter.otlp.headers":"private-fixture","session.ttl":"48h"}`, "--dry-run"})
	})
	if err != nil || strings.Contains(out, "private-fixture") || strings.Count(out, "[redacted]") != 3 || !strings.Contains(out, "48h") {
		t.Fatalf("settings preview should retain public fields and mask all secrets, err=%v", err)
	}
}
