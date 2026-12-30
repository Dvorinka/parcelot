package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func isolateCLIHelpTest(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PARCELOT_PROFILE", "")
	t.Setenv("PARCELOT_URL", "")
	t.Setenv("PARCELOT_TOKEN", "")
	t.Setenv("PARCELOT_EMAIL", "")
	t.Setenv("PARCELOT_PASSWORD", "")
}

func helpTestServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	hits := &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(server.Close)
	return server, hits
}

func TestCLISpecialHelpDoesNotExecuteCommands(t *testing.T) {
	for _, helpArg := range []string{"--help", "-h", "help"} {
		t.Run("logout "+helpArg, func(t *testing.T) {
			isolateCLIHelpTest(t)
			server, hits := helpTestServer(t)
			t.Setenv("PARCELOT_URL", server.URL)
			t.Setenv("PARCELOT_TOKEN", "stored-token")
			if err := saveProfileConfig("default", server.URL, "stored-token"); err != nil {
				t.Fatal(err)
			}
			path, err := configFilePath()
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			out, err := captureStdout(t, func() error { return run([]string{"logout", helpArg}) })
			if err != nil {
				t.Fatalf("logout %s error = %v", helpArg, err)
			}
			if !strings.Contains(out, "Usage: parcelot logout") {
				t.Fatalf("logout %s output = %q", helpArg, out)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatalf("logout %s modified config: before=%s after=%s", helpArg, before, after)
			}
			if hits.Load() != 0 {
				t.Fatalf("logout %s called API %d times", helpArg, hits.Load())
			}
		})

		t.Run("login "+helpArg, func(t *testing.T) {
			isolateCLIHelpTest(t)
			server, hits := helpTestServer(t)
			t.Setenv("PARCELOT_URL", server.URL)
			t.Setenv("PARCELOT_EMAIL", "operator@example.invalid")
			t.Setenv("PARCELOT_PASSWORD", "secret")
			out, err := captureStdout(t, func() error { return run([]string{"login", helpArg}) })
			if err != nil {
				t.Fatalf("login %s error = %v", helpArg, err)
			}
			if !strings.Contains(out, "Usage: parcelot login") {
				t.Fatalf("login %s output = %q", helpArg, out)
			}
			path, err := configFilePath()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("login %s wrote config file: %v", helpArg, err)
			}
			if hits.Load() != 0 {
				t.Fatalf("login %s called API %d times", helpArg, hits.Load())
			}
		})

		t.Run("whoami "+helpArg, func(t *testing.T) {
			isolateCLIHelpTest(t)
			server, hits := helpTestServer(t)
			t.Setenv("PARCELOT_URL", server.URL)
			t.Setenv("PARCELOT_TOKEN", "stored-token")
			out, err := captureStdout(t, func() error { return run([]string{"whoami", helpArg}) })
			if err != nil {
				t.Fatalf("whoami %s error = %v", helpArg, err)
			}
			if !strings.Contains(out, "Usage: parcelot whoami") {
				t.Fatalf("whoami %s output = %q", helpArg, out)
			}
			if hits.Load() != 0 {
				t.Fatalf("whoami %s called API %d times", helpArg, hits.Load())
			}
		})

		t.Run("ci "+helpArg, func(t *testing.T) {
			isolateCLIHelpTest(t)
			server, hits := helpTestServer(t)
			t.Setenv("PARCELOT_URL", server.URL)
			out, err := captureStdout(t, func() error { return run([]string{"ci", helpArg}) })
			if err != nil {
				t.Fatalf("ci %s error = %v", helpArg, err)
			}
			if !strings.Contains(out, "Usage: parcelot ci") || !strings.Contains(out, "scan") {
				t.Fatalf("ci %s output = %q", helpArg, out)
			}
			if hits.Load() != 0 {
				t.Fatalf("ci %s called API %d times", helpArg, hits.Load())
			}
		})
	}

	t.Run("ci scan --help", func(t *testing.T) {
		isolateCLIHelpTest(t)
		out, err := captureStdout(t, func() error { return run([]string{"ci", "scan", "--help"}) })
		if err != nil {
			t.Fatalf("ci scan --help error = %v", err)
		}
		if !strings.Contains(out, "Usage: parcelot ci") {
			t.Fatalf("ci scan --help output = %q", out)
		}
		if err := runCI([]string{"--help"}); err != nil {
			t.Fatalf("runCI --help error = %v", err)
		}
	})
}

func TestCLITopLevelHelpListsTriageCommandsAndFindingsFlags(t *testing.T) {
	isolateCLIHelpTest(t)
	out, err := captureStdout(t, func() error { return run([]string{"--help"}) })
	if err != nil {
		t.Fatalf("top-level help error = %v", err)
	}
	for _, want := range []string{"project-assessment", "risk-acceptance", "finding list", "project-finding list", "parcelot findings"} {
		if !strings.Contains(out, want) {
			t.Fatalf("top-level help missing %q: %s", want, out)
		}
	}
	for _, noun := range []string{"project-assessment", "risk-acceptance"} {
		out, err := captureStdout(t, func() error { return run([]string{noun, "--help"}) })
		if err != nil {
			t.Fatalf("%s --help error = %v", noun, err)
		}
		if !strings.Contains(out, "Usage: parcelot "+noun) || !strings.Contains(out, "list") {
			t.Fatalf("%s --help output = %q", noun, out)
		}
	}
	findingsHelp, err := captureStdout(t, func() error { return run([]string{"findings", "--help"}) })
	if err != nil {
		t.Fatalf("findings --help error = %v", err)
	}
	for _, want := range []string{"--include-suppressed", "--range-evaluation", "--assessment-state", "range_evaluation", "assessment_state"} {
		if !strings.Contains(findingsHelp, want) {
			t.Fatalf("findings --help missing %q: %s", want, findingsHelp)
		}
	}
	findingListHelp, err := captureStdout(t, func() error { return run([]string{"finding", "list", "--help"}) })
	if err != nil {
		t.Fatalf("finding list --help error = %v", err)
	}
	for _, want := range []string{"--include-suppressed", "--range-evaluation", "--assessment-state"} {
		if !strings.Contains(findingListHelp, want) {
			t.Fatalf("finding list --help missing %q: %s", want, findingListHelp)
		}
	}
}

func TestCLILegacyAliasesHelpShortCircuitWithoutNetworkOrConfig(t *testing.T) {
	legacy := []string{
		"status", "projects", "scans", "fix-week", "autonomy", "health", "jobs",
		"connections", "fleet", "intel", "findings", "quick-scan", "automation",
		"cluster-sync", "sbom", "vex",
	}
	for _, command := range legacy {
		for _, helpArg := range []string{"--help", "-h", "help"} {
			t.Run(command+" "+helpArg, func(t *testing.T) {
				isolateCLIHelpTest(t)
				t.Setenv("PARCELOT_URL", "http://127.0.0.1:9")
				t.Setenv("PARCELOT_TOKEN", "legacy-help-token")
				path, err := configFilePath()
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				badConfig := []byte("{not-valid-json\n")
				if err := os.WriteFile(path, badConfig, 0o600); err != nil {
					t.Fatal(err)
				}
				out, err := captureStdout(t, func() error { return run([]string{command, helpArg}) })
				if err != nil {
					t.Fatalf("%s %s error = %v", command, helpArg, err)
				}
				if !strings.Contains(out, "Usage: parcelot "+command) {
					t.Fatalf("%s %s output = %q", command, helpArg, out)
				}
				after, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if string(after) != string(badConfig) {
					t.Fatalf("%s %s modified config: %s", command, helpArg, after)
				}
			})
		}
	}
}
