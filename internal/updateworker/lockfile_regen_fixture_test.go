package updateworker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dvorinka/parcelot/internal/provider"
	"github.com/dvorinka/parcelot/internal/updatecontract"
)

// This file closes the roadmap T-20 done-when gap for T-32: Bundler, Composer,
// NuGet and Pub lockfile regeneration must open a correct draft PR against a
// fixture repository, proven with real git and real HTTP instead of a mock
// CommandRunner. Package managers are replaced by executable PATH stubs that
// assert the exact argv and the script-blocking environment, then perform a
// deterministic lockfile rewrite; git and the provider HTTP calls are real.

// fixtureCase describes one ecosystem fixture: manifest + lockfile content,
// the manager stub expectation, and the expected plan/apply evidence.
type fixtureCase struct {
	name                string
	ecosystem           string
	pkg                 string
	target              string
	sourcePath          string
	manifestName        string
	manifestBody        string
	lockName            string
	lockBody            string
	manager             string
	wantArgv            []string
	lockOld             string
	lockNew             string
	wantBranch          string
	wantFiles           []string
	wantManifest        string
	fromVersion         string
	wantCandidateSource string
	prBodyLine          string
}

func fixtureCases() []fixtureCase {
	return []fixtureCase{
		{
			name: "bundler", ecosystem: "rubygems", pkg: "nokogiri", target: "1.15.0",
			sourcePath:          "Gemfile.lock",
			manifestName:        "Gemfile",
			manifestBody:        "source \"https://rubygems.org\"\n\ngem \"nokogiri\", \"~> 1.13.0\"\n",
			lockName:            "Gemfile.lock",
			lockBody:            "GEM\n  specs:\n    nokogiri (1.13.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  nokogiri (~> 1.13.0)\n",
			manager:             "bundle",
			wantArgv:            []string{"lock", "--update"},
			lockOld:             "1.13.0",
			lockNew:             "1.15.0",
			wantBranch:          "parcelot/lockfile-regen/rubygems-nokogiri-1-15-0",
			wantFiles:           []string{"Gemfile", "Gemfile.lock"},
			wantManifest:        "~> 1.15.0",
			fromVersion:         "1.13.0",
			wantCandidateSource: "Gemfile",
			prBodyLine:          "- nokogiri (rubygems) -> 1.15.0 in Gemfile.lock",
		},
		{
			name: "composer", ecosystem: "composer", pkg: "monolog/monolog", target: "3.0.0",
			sourcePath:          "composer.lock",
			manifestName:        "composer.json",
			manifestBody:        `{"require":{"monolog/monolog":"^2.9"}}`,
			lockName:            "composer.lock",
			lockBody:            `{"packages":[{"name":"monolog/monolog","version":"2.9.0"}]}`,
			manager:             "composer",
			wantArgv:            []string{"update", "--with-dependencies", "--no-install", "--no-scripts"},
			lockOld:             "2.9.0",
			lockNew:             "3.0.0",
			wantBranch:          "parcelot/lockfile-regen/composer-monolog-monolog-3-0-0",
			wantFiles:           []string{"composer.json", "composer.lock"},
			wantManifest:        `"monolog/monolog":"^3.0.0"`,
			fromVersion:         "2.9",
			wantCandidateSource: "composer.json",
			prBodyLine:          "- monolog/monolog (composer) -> 3.0.0 in composer.lock",
		},
		{
			name: "nuget", ecosystem: "nuget", pkg: "Newtonsoft.Json", target: "13.0.3",
			sourcePath:          "packages.lock.json",
			manifestName:        "App.csproj",
			manifestBody:        "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.1\" />\n  </ItemGroup>\n</Project>\n",
			lockName:            "packages.lock.json",
			lockBody:            `{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}`,
			manager:             "dotnet",
			wantArgv:            []string{"restore", "--force-evaluate"},
			lockOld:             "12.0.1",
			lockNew:             "13.0.3",
			wantBranch:          "parcelot/lockfile-regen/nuget-newtonsoft-json-13-0-3",
			wantFiles:           []string{"App.csproj", "packages.lock.json"},
			wantManifest:        `Version="13.0.3"`,
			fromVersion:         "12.0.1",
			wantCandidateSource: "App.csproj",
			prBodyLine:          "- Newtonsoft.Json (nuget) -> 13.0.3 in packages.lock.json",
		},
		{
			name: "pub", ecosystem: "pub", pkg: "http", target: "1.2.0",
			sourcePath:          "pubspec.lock",
			manifestName:        "pubspec.yaml",
			manifestBody:        "name: app\ndependencies:\n  http: ^0.13.0\n",
			lockName:            "pubspec.lock",
			lockBody:            "packages:\n  http:\n    version: \"0.13.0\"\n",
			manager:             "dart",
			wantArgv:            []string{"pub", "upgrade"},
			lockOld:             "0.13.0",
			lockNew:             "1.2.0",
			wantBranch:          "parcelot/lockfile-regen/pub-http-1-2-0",
			wantFiles:           []string{"pubspec.yaml", "pubspec.lock"},
			wantManifest:        "http: ^1.2.0",
			fromVersion:         "0.13.0",
			wantCandidateSource: "pubspec.yaml",
			prBodyLine:          "- http (pub) -> 1.2.0 in pubspec.lock",
		},
	}
}

// forgeRequest is one HTTP request recorded by the fixture forge.
type forgeRequest struct {
	Method string
	Path   string
	Auth   string
	Body   map[string]any
}

// fixtureForge is a local httptest GitHub-API fixture: it records every
// request and serves repo metadata, pull request, issue and commit-status
// writes for acme/fixture.
type fixtureForge struct {
	srv      *httptest.Server
	token    string
	mu       sync.Mutex
	reqs     []forgeRequest
	rejectPR bool
}

func newFixtureForge(t *testing.T, token string) *fixtureForge {
	t.Helper()
	f := &fixtureForge{token: token}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixtureForge) handle(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{}
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, forgeRequest{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: body})
	reject := f.rejectPR
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/fixture":
		_ = json.NewEncoder(w).Encode(map[string]any{"full_name": "acme/fixture", "default_branch": "main"})
	case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/fixture/pulls":
		if reject {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "Validation Failed"})
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number":   7,
			"html_url": f.srv.URL + "/acme/fixture/pull/7",
			"draft":    body["draft"],
			"head":     map[string]any{"sha": strings.Repeat("0", 40)},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/fixture/issues":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number": 11, "title": body["title"], "state": "open",
			"html_url": f.srv.URL + "/acme/fixture/issues/11",
		})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/fixture/statuses/"):
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"state": body["state"],
			"sha":   strings.TrimPrefix(r.URL.Path, "/repos/acme/fixture/statuses/"),
		})
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "parcelot-bot"})
	default:
		http.NotFound(w, r)
	}
}

func (f *fixtureForge) setRejectPR(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rejectPR = v
}

func (f *fixtureForge) count(method, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.reqs {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

func (f *fixtureForge) find(method, path string) *forgeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.reqs {
		if f.reqs[i].Method == method && f.reqs[i].Path == path {
			return &f.reqs[i]
		}
	}
	return nil
}

// stubTemplate is the executable PATH stub installed for each package
// manager. It asserts the exact argv, refuses install tokens, asserts the
// script-blocking environment (and that no PARCELOT_* credential leaked), records
// the invocation, and deterministically rewrites the lockfile. A
// fail-manager marker next to TMPDIR forces a non-zero exit for error-path
// tests.
const stubTemplate = `#!/bin/sh
# Fixture stub for @MANAGER@ generated by lockfile_regen_fixture_test.go.
set -u
mkdir -p "$TMPDIR"
log="$TMPDIR/../manager-stub-calls.log"
{
  printf '%s' '@MANAGER@'
  for a in "$@"; do printf ' %s' "$a"; done
  printf '\n'
} >> "$log"
if [ -f "$TMPDIR/../fail-manager" ]; then
  echo "@MANAGER@ stub: forced failure marker present" >&2
  exit 1
fi
if [ "$#" -ne @ARGC@ ] || [ "$*" != "@ARGV@" ]; then
  echo "@MANAGER@ stub: unexpected argv: $*" >&2
  exit 64
fi
for a in "$@"; do
  if [ "$a" = "install" ]; then
    echo "@MANAGER@ stub: install token in argv; install scripts must not run" >&2
    exit 66
  fi
done
if [ "${CI:-}" != "true" ]; then
  echo "@MANAGER@ stub: CI=true missing from regen env" >&2
  exit 65
fi
if [ "${npm_config_ignore_scripts:-}" != "true" ]; then
  echo "@MANAGER@ stub: npm_config_ignore_scripts=true missing from regen env" >&2
  exit 65
fi
if env | grep -q '^PARCELOT_'; then
  echo "@MANAGER@ stub: PARCELOT_* credential leaked into regen env" >&2
  exit 65
fi
if ! grep -qF '@OLD@' '@LOCKNAME@'; then
  echo "@MANAGER@ stub: expected version @OLD@ missing from @LOCKNAME@" >&2
  exit 67
fi
sed -i 's|@OLD_SED@|@NEW_SED@|g' '@LOCKNAME@'
exit 0
`

func sedPatternEscape(s string) string {
	return strings.NewReplacer(
		`\`, `\\`, `|`, `\|`, `.`, `\.`, `[`, `\[`, `]`, `\]`,
		`*`, `\*`, `^`, `\^`, `$`, `\$`, `(`, `\(`, `)`, `\)`,
	).Replace(s)
}

func sedReplacementEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `&`, `\&`, `|`, `\|`).Replace(s)
}

// writeManagerStub installs an executable stub for manager into binDir.
func writeManagerStub(t *testing.T, binDir, manager string, wantArgv []string, lockName, oldVersion, newVersion string) {
	t.Helper()
	script := strings.NewReplacer(
		"@MANAGER@", manager,
		"@ARGC@", strconv.Itoa(len(wantArgv)),
		"@ARGV@", strings.Join(wantArgv, " "),
		"@LOCKNAME@", lockName,
		"@OLD_SED@", sedPatternEscape(oldVersion),
		"@NEW_SED@", sedReplacementEscape(newVersion),
		"@OLD@", oldVersion,
	).Replace(stubTemplate)
	path := filepath.Join(binDir, manager)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// installFixtureStub puts the manager stub first on PATH for this test.
func installFixtureStub(t *testing.T, tc fixtureCase) {
	t.Helper()
	stubBin := t.TempDir()
	writeManagerStub(t, stubBin, tc.manager, tc.wantArgv, tc.lockName, tc.lockOld, tc.lockNew)
	t.Setenv("PATH", stubBin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func requireFixtureGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
}

func fixtureGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func fixtureBareGit(t *testing.T, bare string, args ...string) string {
	t.Helper()
	full := append([]string{"--git-dir=" + bare}, args...)
	return fixtureGit(t, bare, full...)
}

// createFixtureRemote builds a real bare git remote seeded with the fixture
// files on branch main, and returns the bare repository path.
func createFixtureRemote(t *testing.T, files map[string]string) string {
	t.Helper()
	seed := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(seed, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fixtureGit(t, seed, "init", "-q", "-b", "main")
	fixtureGit(t, seed, "add", "-A")
	fixtureGit(t, seed, "-c", "user.email=fixture@localhost", "-c", "user.name=fixture",
		"-c", "commit.gpgsign=false", "commit", "-qm", "fixture seed")
	bare := filepath.Join(t.TempDir(), "forge.git")
	fixtureGit(t, seed, "init", "-q", "--bare", "-b", "main", bare)
	fixtureGit(t, seed, "remote", "add", "origin", bare)
	fixtureGit(t, seed, "push", "-q", "origin", "main")
	fixtureGit(t, seed, "--git-dir="+bare, "symbolic-ref", "HEAD", "refs/heads/main")
	return bare
}

func fixturePlanWork(t *testing.T, patches []updatecontract.TargetPatch) updatecontract.WorkEnvelope {
	t.Helper()
	return testLockfileWork(patches)
}

func fixtureApplyWork(t *testing.T, patches []updatecontract.TargetPatch, digest string) updatecontract.WorkEnvelope {
	t.Helper()
	work := testWorkEnvelope(updatecontract.PhaseApply, updatecontract.GroupingNone, nil)
	work.Engine = updatecontract.EngineSpec{Name: updatecontract.EngineLockfileRegen, Version: "1.0.0", PolicySHA256: strings.Repeat("b", 64)}
	work.TargetPatches = patches
	work.ApprovedPlanDigest = digest
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}
	return work
}

// runFixtureWork drives the real executeLockfileRegenWork plan/apply path with
// real subprocess execution and captures the result envelope.
func runFixtureWork(t *testing.T, runner *Runner, work updatecontract.WorkEnvelope, repoDir, workDir string, cred BrokeredCredential) updatecontract.ResultEnvelope {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	cause := &cancellationCause{}
	wg := &sync.WaitGroup{}
	var captured updatecontract.ResultEnvelope
	completeWith := func(res updatecontract.ResultEnvelope) error {
		captured = res
		return nil
	}
	hasCred := false
	secrets := []string{}
	if cred.Token != "" {
		secrets = append(secrets, cred.Token)
	}
	err := runner.executeLockfileRegenWork(runCtx, work, repoDir, workDir, filepath.Join(workDir, "tmp"),
		cred, &hasCred, secrets, cause, cancelRun, wg, completeWith)
	if err != nil {
		t.Fatalf("executeLockfileRegenWork: %v", err)
	}
	return captured
}

func readStubLog(t *testing.T, workDir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(workDir, "manager-stub-calls.log"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// pointFixtureForge redirects the worker's GitHub API base and apply-phase
// clone URL at the local fixture forge and bare remote.
func pointFixtureForge(t *testing.T, forge *fixtureForge, bare string) {
	t.Helper()
	oldAPI := githubAPIBase
	githubAPIBase = forge.srv.URL
	oldClone := lockfileRegenCloneURL
	lockfileRegenCloneURL = func(cred BrokeredCredential) string { return bare }
	t.Cleanup(func() {
		githubAPIBase = oldAPI
		lockfileRegenCloneURL = oldClone
	})
}

// TestLockfileRegenFixtureDraftPR proves, for Bundler, Composer, NuGet and
// Pub, that the real plan+apply path regenerates the lockfile in a real fixture
// git repository, pushes a real branch with exactly the expected changed files,
// and opens a correct draft PR over real HTTP against a local fixture forge.
func TestLockfileRegenFixtureDraftPR(t *testing.T) {
	requireFixtureGit(t)

	for _, tc := range fixtureCases() {
		t.Run(tc.name, func(t *testing.T) {
			installFixtureStub(t, tc)
			forge := newFixtureForge(t, "fixture-token")
			files := map[string]string{tc.manifestName: tc.manifestBody, tc.lockName: tc.lockBody}
			bare := createFixtureRemote(t, files)
			pointFixtureForge(t, forge, bare)

			runner := NewRunner(Config{Server: "http://127.0.0.1", Token: "test", WorkDir: t.TempDir()}, nil)
			patches := []updatecontract.TargetPatch{{
				Ecosystem: tc.ecosystem, PackageName: tc.pkg, TargetVersion: tc.target, SourcePath: tc.sourcePath,
			}}

			// Plan phase against a materialized-style directory (no .git), the
			// same shape the control plane hands the worker.
			planRepo := t.TempDir()
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(planRepo, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			planWorkDir := t.TempDir()
			planEnv := runFixtureWork(t, runner, fixturePlanWork(t, patches), planRepo, planWorkDir, BrokeredCredential{})
			if planEnv.Status != updatecontract.ResultSucceeded {
				t.Fatalf("plan status = %s, errors = %+v", planEnv.Status, planEnv.Errors)
			}
			if planEnv.Plan == nil || len(planEnv.Plan.Candidates) != 1 {
				t.Fatalf("plan candidates = %+v", planEnv.Plan)
			}
			cand := planEnv.Plan.Candidates[0]
			if cand.PackageName != tc.pkg || cand.Ecosystem != tc.ecosystem ||
				cand.FromVersion != tc.fromVersion || cand.ToVersion != tc.target ||
				cand.Branch != tc.wantBranch || cand.SourcePath != tc.wantCandidateSource ||
				cand.UpdateType != "pin" {
				t.Fatalf("unexpected candidate: %+v", cand)
			}
			digest := planEnv.PlanDigest
			if len(digest) != 64 {
				t.Fatalf("plan digest = %q", digest)
			}
			if d, err := planEnv.Plan.ComputePlanDigest(); err != nil || d != digest {
				t.Fatalf("plan digest mismatch: recomputed %q err=%v", d, err)
			}
			for _, want := range []string{"b/" + tc.manifestName, "b/" + tc.lockName, tc.target} {
				if !strings.Contains(planEnv.PlanDiff, want) {
					t.Fatalf("plan diff missing %q:\n%s", want, planEnv.PlanDiff)
				}
			}
			if n := forge.count(http.MethodPost, "/repos/acme/fixture/pulls"); n != 0 {
				t.Fatalf("plan phase must not open PRs, forge saw %d", n)
			}
			wantCall := tc.manager + " " + strings.Join(tc.wantArgv, " ")
			if lines := readStubLog(t, planWorkDir); len(lines) != 1 || lines[0] != wantCall {
				t.Fatalf("plan stub calls = %v, want [%q]", lines, wantCall)
			}
			planLock, err := os.ReadFile(filepath.Join(planRepo, tc.lockName))
			if err != nil || !strings.Contains(string(planLock), tc.lockNew) {
				t.Fatalf("plan lockfile not regenerated: %q err=%v", planLock, err)
			}

			// Apply phase: real clone from the fixture remote, real regen, real
			// push, real draft PR over HTTP.
			applyWorkDir := t.TempDir()
			applyEnv := runFixtureWork(t, runner, fixtureApplyWork(t, patches, digest), t.TempDir(), applyWorkDir,
				BrokeredCredential{Token: "fixture-token", Repository: "acme/fixture"})
			if applyEnv.Status != updatecontract.ResultSucceeded {
				t.Fatalf("apply status = %s, errors = %+v", applyEnv.Status, applyEnv.Errors)
			}
			pr := applyEnv.PullRequest
			if pr == nil {
				t.Fatal("apply succeeded without PR evidence")
			}
			if pr.Number != 7 || pr.Branch != tc.wantBranch || pr.URL != forge.srv.URL+"/acme/fixture/pull/7" {
				t.Fatalf("unexpected PR evidence: %+v", pr)
			}
			if applyEnv.PlanDigest != digest {
				t.Fatalf("apply digest = %q, want approved %q", applyEnv.PlanDigest, digest)
			}

			// Real git proof inside the fixture remote.
			headSHA := fixtureBareGit(t, bare, "rev-parse", "refs/heads/"+tc.wantBranch)
			if pr.HeadSHA != headSHA {
				t.Fatalf("PR head SHA %q != pushed commit %q", pr.HeadSHA, headSHA)
			}
			changed := fixtureBareGit(t, bare, "diff", "--name-only", "main", tc.wantBranch)
			gotFiles := strings.Split(changed, "\n")
			sort.Strings(gotFiles)
			wantFiles := append([]string{}, tc.wantFiles...)
			sort.Strings(wantFiles)
			if strings.Join(gotFiles, ",") != strings.Join(wantFiles, ",") {
				t.Fatalf("changed files = %v, want %v", gotFiles, wantFiles)
			}
			if msg := fixtureBareGit(t, bare, "log", "--format=%s", "-1", tc.wantBranch); msg != "parcelot: lockfile-regen security fix" {
				t.Fatalf("commit message = %q", msg)
			}
			if lock := fixtureBareGit(t, bare, "show", tc.wantBranch+":"+tc.lockName); !strings.Contains(lock, tc.lockNew) {
				t.Fatalf("pushed lockfile missing %q:\n%s", tc.lockNew, lock)
			}
			if manifest := fixtureBareGit(t, bare, "show", tc.wantBranch+":"+tc.manifestName); !strings.Contains(manifest, tc.wantManifest) {
				t.Fatalf("pushed manifest missing %q:\n%s", tc.wantManifest, manifest)
			}
			if lock := fixtureBareGit(t, bare, "show", "main:"+tc.lockName); !strings.Contains(lock, tc.lockOld) {
				t.Fatalf("main branch lockfile was modified:\n%s", lock)
			}

			// Real HTTP proof at the fixture forge: one draft PR with the
			// correct title, body, head branch and base.
			prReq := forge.find(http.MethodPost, "/repos/acme/fixture/pulls")
			if prReq == nil {
				t.Fatal("forge never received the pull request creation")
			}
			if prReq.Auth != "Bearer fixture-token" {
				t.Fatalf("PR request auth = %q", prReq.Auth)
			}
			if prReq.Body["title"] != "parcelot: lockfile-regen security fix" {
				t.Fatalf("PR title = %v", prReq.Body["title"])
			}
			if prReq.Body["head"] != tc.wantBranch || prReq.Body["base"] != "main" {
				t.Fatalf("PR head/base = %v/%v", prReq.Body["head"], prReq.Body["base"])
			}
			if prReq.Body["draft"] != true {
				t.Fatalf("PR draft = %v, want true (roadmap T-20 draft PR)", prReq.Body["draft"])
			}
			prBody, _ := prReq.Body["body"].(string)
			if !strings.Contains(prBody, tc.prBodyLine) || !strings.Contains(prBody, "Scripts were disabled during regeneration.") {
				t.Fatalf("PR body missing patch line or script notice:\n%s", prBody)
			}
			if n := forge.count(http.MethodGet, "/repos/acme/fixture"); n != 1 {
				t.Fatalf("default-branch lookups = %d, want 1", n)
			}

			// Stub proof: exactly one manager invocation with the exact argv;
			// the stub itself rejected any install token or env leak.
			if lines := readStubLog(t, applyWorkDir); len(lines) != 1 || lines[0] != wantCall {
				t.Fatalf("apply stub calls = %v, want [%q]", lines, wantCall)
			}
		})
	}
}

// TestLockfileRegenFixtureManagerFailureLeavesNoPR proves the error path: when
// the package manager fails, the apply run fails with lockfile_regen_failed,
// no branch is pushed and no pull request HTTP request is made.
func TestLockfileRegenFixtureManagerFailureLeavesNoPR(t *testing.T) {
	requireFixtureGit(t)
	tc := fixtureCases()[0]
	installFixtureStub(t, tc)
	forge := newFixtureForge(t, "fixture-token")
	files := map[string]string{tc.manifestName: tc.manifestBody, tc.lockName: tc.lockBody}
	bare := createFixtureRemote(t, files)
	pointFixtureForge(t, forge, bare)

	runner := NewRunner(Config{Server: "http://127.0.0.1", Token: "test", WorkDir: t.TempDir()}, nil)
	patches := []updatecontract.TargetPatch{{
		Ecosystem: tc.ecosystem, PackageName: tc.pkg, TargetVersion: tc.target, SourcePath: tc.sourcePath,
	}}

	applyWorkDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(applyWorkDir, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(applyWorkDir, "fail-manager"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := runFixtureWork(t, runner, fixtureApplyWork(t, patches, strings.Repeat("0", 64)), t.TempDir(), applyWorkDir,
		BrokeredCredential{Token: "fixture-token", Repository: "acme/fixture"})
	if env.Status != updatecontract.ResultFailed {
		t.Fatalf("status = %s, want failed", env.Status)
	}
	if len(env.Errors) != 1 || env.Errors[0].Code != "lockfile_regen_failed" {
		t.Fatalf("errors = %+v", env.Errors)
	}
	if !strings.Contains(env.Errors[0].Message, "forced failure marker") {
		t.Fatalf("error message missing stub output: %q", env.Errors[0].Message)
	}
	if env.PullRequest != nil {
		t.Fatalf("manager failure produced PR evidence: %+v", env.PullRequest)
	}
	if n := forge.count(http.MethodPost, "/repos/acme/fixture/pulls"); n != 0 {
		t.Fatalf("forge received %d PR requests after manager failure", n)
	}
	if n := forge.count(http.MethodGet, "/repos/acme/fixture"); n != 0 {
		t.Fatalf("forge received %d repo lookups after manager failure", n)
	}
	refs := fixtureBareGit(t, bare, "for-each-ref", "--format=%(refname)", "refs/heads/")
	if refs != "refs/heads/main" {
		t.Fatalf("remote branches after failure = %q, want only main", refs)
	}
	wantCall := tc.manager + " " + strings.Join(tc.wantArgv, " ")
	if lines := readStubLog(t, applyWorkDir); len(lines) != 1 || lines[0] != wantCall {
		t.Fatalf("stub calls = %v, want [%q]", lines, wantCall)
	}
}

// TestLockfileRegenFixtureForgeRejectsPR covers the second error path: the
// regen and push succeed but the forge rejects the pull request, so the run
// fails with a retryable pr_open_failed and no PR evidence.
func TestLockfileRegenFixtureForgeRejectsPR(t *testing.T) {
	requireFixtureGit(t)
	tc := fixtureCases()[0]
	installFixtureStub(t, tc)
	forge := newFixtureForge(t, "fixture-token")
	files := map[string]string{tc.manifestName: tc.manifestBody, tc.lockName: tc.lockBody}
	bare := createFixtureRemote(t, files)
	pointFixtureForge(t, forge, bare)

	runner := NewRunner(Config{Server: "http://127.0.0.1", Token: "test", WorkDir: t.TempDir()}, nil)
	patches := []updatecontract.TargetPatch{{
		Ecosystem: tc.ecosystem, PackageName: tc.pkg, TargetVersion: tc.target, SourcePath: tc.sourcePath,
	}}

	planRepo := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(planRepo, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	planEnv := runFixtureWork(t, runner, fixturePlanWork(t, patches), planRepo, t.TempDir(), BrokeredCredential{})
	if planEnv.Status != updatecontract.ResultSucceeded {
		t.Fatalf("plan status = %s, errors = %+v", planEnv.Status, planEnv.Errors)
	}

	forge.setRejectPR(true)
	applyEnv := runFixtureWork(t, runner, fixtureApplyWork(t, patches, planEnv.PlanDigest), t.TempDir(), t.TempDir(),
		BrokeredCredential{Token: "fixture-token", Repository: "acme/fixture"})
	if applyEnv.Status != updatecontract.ResultFailed {
		t.Fatalf("status = %s, want failed", applyEnv.Status)
	}
	if len(applyEnv.Errors) != 1 || applyEnv.Errors[0].Code != "pr_open_failed" || !applyEnv.Errors[0].Retryable {
		t.Fatalf("errors = %+v", applyEnv.Errors)
	}
	if !strings.Contains(applyEnv.Errors[0].Message, "api status 422") {
		t.Fatalf("error message = %q", applyEnv.Errors[0].Message)
	}
	if applyEnv.PullRequest != nil {
		t.Fatalf("rejected PR produced evidence: %+v", applyEnv.PullRequest)
	}
	if n := forge.count(http.MethodPost, "/repos/acme/fixture/pulls"); n != 1 {
		t.Fatalf("forge PR attempts = %d, want 1", n)
	}
	// The push precedes PR creation, so the branch exists on the remote even
	// though the run failed; the retryable error lets the operator re-run.
	refs := fixtureBareGit(t, bare, "for-each-ref", "--format=%(refname)", "refs/heads/")
	if !strings.Contains(refs, "refs/heads/"+tc.wantBranch) {
		t.Fatalf("expected pushed branch after PR rejection, refs = %q", refs)
	}
}

// TestLockfileRegenFixtureForgeProviderSurface proves the same fixture forge
// pattern serves the provider write surface (issue + commit status) over real
// HTTP with the brokered token, alongside the lockfile-regen draft PR.
func TestLockfileRegenFixtureForgeProviderSurface(t *testing.T) {
	forge := newFixtureForge(t, "fixture-token")
	ctx := context.Background()

	client, err := provider.NewGitHubPATClient(forge.srv.URL, "fixture-token", "")
	if err != nil {
		t.Fatalf("NewGitHubPATClient: %v", err)
	}
	iss, err := client.CreateIssue(ctx, provider.IssueInput{
		Owner: "acme", Repo: "fixture",
		Title: "parcelot security fix needs manual triage",
		Body:  "lockfile regeneration failed for nokogiri",
	})
	if err != nil || iss.Number != 11 {
		t.Fatalf("CreateIssue = %+v, %v", iss, err)
	}
	sha := strings.Repeat("a", 40)
	if err := client.CreateCommitStatus(ctx, provider.CommitStatusInput{
		Owner: "acme", Repo: "fixture", SHA: sha, State: "success",
		TargetURL: "https://parcelot.example/scan/1", Description: "clean", Context: "parcelot/security-scan",
	}); err != nil {
		t.Fatalf("CreateCommitStatus: %v", err)
	}

	issueReq := forge.find(http.MethodPost, "/repos/acme/fixture/issues")
	if issueReq == nil || issueReq.Auth != "Bearer fixture-token" || issueReq.Body["title"] != "parcelot security fix needs manual triage" {
		t.Fatalf("issue request = %+v", issueReq)
	}
	statusReq := forge.find(http.MethodPost, "/repos/acme/fixture/statuses/"+sha)
	if statusReq == nil || statusReq.Auth != "Bearer fixture-token" ||
		statusReq.Body["state"] != "success" || statusReq.Body["context"] != "parcelot/security-scan" {
		t.Fatalf("status request = %+v", statusReq)
	}
}
