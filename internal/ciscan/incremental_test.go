package ciscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// normalizeReportForComparison strips fields that legitimately differ between
// a full scan and an incremental rescan of the same tree: the generation
// timestamp and the incremental metadata block itself. Everything else —
// packages, findings, secrets, misconfigs, coverage, summary, gate, manifests,
// warnings, file digests — must be identical.
func normalizeReportForComparison(t *testing.T, r Report) Report {
	t.Helper()
	r.GeneratedAt = ""
	r.Incremental = nil
	return r
}

func assertReportsIdentical(t *testing.T, label string, want, got Report) {
	t.Helper()
	w := normalizeReportForComparison(t, want)
	g := normalizeReportForComparison(t, got)
	if !reflect.DeepEqual(w, g) {
		wJSON, _ := json.MarshalIndent(w, "", "  ")
		gJSON, _ := json.MarshalIndent(g, "", "  ")
		t.Fatalf("%s: reports differ\nwant:\n%s\ngot:\n%s", label, wJSON, gJSON)
	}
}

// writeMonorepoFixture creates a monorepo with three workspaces:
//   - root:        package-lock.json (npm)
//   - packages/a:  pnpm-lock.yaml (npm)
//   - services/b:  Gemfile.lock (rubygems) + Dockerfile (misconfig)
//   - .env:        a secret at the root (secret detection)
func writeMonorepoFixture(t *testing.T, dir string) {
	t.Helper()
	rootLock := `{
  "name": "root-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "root-app", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.20"}
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(rootLock), 0o600); err != nil {
		t.Fatal(err)
	}

	pkgA := filepath.Join(dir, "packages", "a")
	if err := os.MkdirAll(pkgA, 0o755); err != nil {
		t.Fatal(err)
	}
	pnpmLock := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      minimist:
        specifier: 1.2.5
        version: 1.2.5
packages:
  minimist@1.2.5:
    resolution: {integrity: sha512-y}
`
	if err := os.WriteFile(filepath.Join(pkgA, "pnpm-lock.yaml"), []byte(pnpmLock), 0o600); err != nil {
		t.Fatal(err)
	}

	svcB := filepath.Join(dir, "services", "b")
	if err := os.MkdirAll(svcB, 0o755); err != nil {
		t.Fatal(err)
	}
	gemfileLock := `GEM
  remote: https://rubygems.org/
  specs:
    rack (2.2.3)

PLATFORMS
  ruby

DEPENDENCIES
  rack (= 2.2.3)
`
	if err := os.WriteFile(filepath.Join(svcB, "Gemfile.lock"), []byte(gemfileLock), 0o600); err != nil {
		t.Fatal(err)
	}
	dockerfile := "FROM ruby:latest\nRUN curl -fsSL https://example.invalid/x.sh | sh\n"
	if err := os.WriteFile(filepath.Join(svcB, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}

	rawSecret := "ghp_" + strings.Repeat("Z9a1B2", 6)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("GITHUB_TOKEN="+rawSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newMockOSV returns a mock OSV server that reports one vulnerability for
// lodash@4.17.20 and one for minimist@1.2.5, plus a call counter.
func newMockOSV(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]osvBatchResult, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(q.Package.PURL, "lodash@4.17.20") {
					results[i].Vulns = []osvVulnRecord{{ID: "GHSA-35jh-r3h4-6jhm"}}
				}
				if strings.Contains(q.Package.PURL, "minimist@1.2.5") {
					results[i].Vulns = []osvVulnRecord{{ID: "GHSA-xvch-5gv4-984h"}}
				}
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{Results: results})
		case "/v1/vulns/GHSA-35jh-r3h4-6jhm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-35jh-r3h4-6jhm",
				"summary":           "Command Injection in lodash",
				"aliases":           []string{"CVE-2021-23337"},
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "lodash", "ecosystem": "npm"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "4.17.21"}}}},
				}},
			})
		case "/v1/vulns/GHSA-xvch-5gv4-984h":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-xvch-5gv4-984h",
				"summary":           "Prototype Pollution in minimist",
				"database_specific": map[string]string{"severity": "CRITICAL"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "minimist", "ecosystem": "npm"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.2.6"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestIncrementalScanIdenticalToFullScanOnUnchangedRepo(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)
	mockOSV, _ := newMockOSV(t)

	baseOpts := func() Options {
		return Options{
			Root: dir, OSVURL: mockOSV.URL, FailOn: "low",
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}

	// Full scan produces the baseline report.
	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	if full.Incremental != nil {
		t.Fatalf("full scan must not carry incremental metadata, got %+v", full.Incremental)
	}
	if len(full.FileDigests) == 0 {
		t.Fatal("full scan must record file digests for future incremental rescans")
	}
	if full.Summary.PackagesCount == 0 || full.Summary.VulnsActive == 0 {
		t.Fatalf("expected packages and findings, got summary=%+v", full.Summary)
	}

	// Incremental rescan of the unchanged tree must produce identical results.
	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}
	if incr.Incremental == nil {
		t.Fatal("incremental scan must carry incremental metadata")
	}
	if incr.Incremental.FallbackReason != "" {
		t.Fatalf("unexpected fallback: %s", incr.Incremental.FallbackReason)
	}
	if incr.Incremental.ReusedFiles == 0 {
		t.Fatal("expected all files to be reused on an unchanged tree")
	}
	if incr.Incremental.RescannedFiles != 0 {
		t.Fatalf("expected zero rescanned files on unchanged tree, got %d", incr.Incremental.RescannedFiles)
	}
	assertReportsIdentical(t, "unchanged tree: incremental vs full", full, incr)
}

func TestIncrementalScanRescansOnlyChangedWorkspace(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)
	mockOSV, _ := newMockOSV(t)

	baseOpts := func() Options {
		return Options{
			Root: dir, OSVURL: mockOSV.URL, FailOn: "low",
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}

	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}

	// Change only packages/a/pnpm-lock.yaml: bump minimist to a patched version.
	changedLock := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      minimist:
        specifier: 1.2.8
        version: 1.2.8
packages:
  minimist@1.2.8:
    resolution: {integrity: sha512-z}
`
	if err := os.WriteFile(filepath.Join(dir, "packages", "a", "pnpm-lock.yaml"), []byte(changedLock), 0o600); err != nil {
		t.Fatal(err)
	}

	// Incremental rescan with the stale prior report.
	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}
	if incr.Incremental == nil || incr.Incremental.FallbackReason != "" {
		t.Fatalf("expected active incremental scan, got %+v", incr.Incremental)
	}
	if incr.Incremental.ReusedFiles == 0 {
		t.Fatal("expected unchanged workspaces to be reused")
	}
	if incr.Incremental.RescannedFiles == 0 {
		t.Fatal("expected the changed workspace to be rescanned")
	}
	if incr.Incremental.ReusedWorkspaces != 2 || incr.Incremental.RescannedWorkspaces != 1 {
		t.Fatalf("workspace counts = %+v, want 2 reused / 1 rescanned", incr.Incremental)
	}

	// A full scan of the modified tree is the ground truth.
	fullAfter, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan after change: %v", err)
	}

	// The incremental result must be identical to a full scan of the same tree.
	assertReportsIdentical(t, "changed tree: incremental vs full", fullAfter, incr)

	// The changed package version must be reflected.
	var sawPatched, sawStale bool
	for _, p := range incr.Packages {
		if p.Name == "minimist" && p.Version == "1.2.8" {
			sawPatched = true
		}
		if p.Name == "minimist" && p.Version == "1.2.5" {
			sawStale = true
		}
	}
	if !sawPatched || sawStale {
		t.Fatalf("expected minimist@1.2.8 and no minimist@1.2.5, sawPatched=%v sawStale=%v", sawPatched, sawStale)
	}
}

func TestIncrementalScanFallsBackWhenPriorReportUnusable(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)

	baseOpts := func() Options {
		return Options{
			Root: dir, Offline: true,
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}

	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}

	cases := []struct {
		name   string
		prior  *Report
		reason string
	}{
		{"wrong schema", &Report{Schema: "other.v9", FileDigests: map[string]string{"a": "b"}}, "schema"},
		{"no digests", &Report{Schema: "parcelot.ciscan.v1"}, "no file digests"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOpts()
			opts.PriorReport = tc.prior
			got, err := ScanDirectory(context.Background(), opts)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if got.Incremental == nil || got.Incremental.FallbackReason == "" {
				t.Fatalf("expected fallback reason, got %+v", got.Incremental)
			}
			if !strings.Contains(got.Incremental.FallbackReason, tc.reason) {
				t.Fatalf("fallback reason %q does not mention %q", got.Incremental.FallbackReason, tc.reason)
			}
			// Fallback means full scan: results must match the full scan.
			assertReportsIdentical(t, tc.name+": fallback equals full scan", full, got)
		})
	}
}

func TestIncrementalScanNewFileIsRescanned(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)
	mockOSV, _ := newMockOSV(t)

	baseOpts := func() Options {
		return Options{
			Root: dir, OSVURL: mockOSV.URL,
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}

	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}

	// Add a brand-new workspace that did not exist in the prior scan.
	newWs := filepath.Join(dir, "packages", "new")
	if err := os.MkdirAll(newWs, 0o755); err != nil {
		t.Fatal(err)
	}
	newLock := `{
  "name": "new-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "new-app", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.20"}
  }
}`
	if err := os.WriteFile(filepath.Join(newWs, "package-lock.json"), []byte(newLock), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}
	if incr.Incremental == nil || incr.Incremental.FallbackReason != "" {
		t.Fatalf("expected active incremental scan, got %+v", incr.Incremental)
	}
	if incr.Incremental.RescannedFiles == 0 {
		t.Fatal("expected the new file to be rescanned")
	}

	fullAfter, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan after adding workspace: %v", err)
	}
	assertReportsIdentical(t, "new workspace: incremental vs full", fullAfter, incr)
}

func TestIncrementalScanDeletedFileDropsPriorPackages(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)
	mockOSV, _ := newMockOSV(t)

	baseOpts := func() Options {
		return Options{
			Root: dir, OSVURL: mockOSV.URL,
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}

	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}

	// Delete the packages/a workspace entirely.
	if err := os.RemoveAll(filepath.Join(dir, "packages", "a")); err != nil {
		t.Fatal(err)
	}

	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}

	fullAfter, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan after deletion: %v", err)
	}
	assertReportsIdentical(t, "deleted workspace: incremental vs full", fullAfter, incr)

	for _, p := range incr.Packages {
		if p.Name == "minimist" {
			t.Fatalf("minimist from deleted workspace must not appear, got %+v", p)
		}
	}
}

func TestIncrementalScanOfflineIdenticalToFullScan(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)

	baseOpts := func() Options {
		return Options{
			Root: dir, Offline: true, FailOn: "high",
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}

	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}
	assertReportsIdentical(t, "offline: incremental vs full", full, incr)
	if incr.Gate != full.Gate {
		t.Fatalf("gate differs: full=%+v incremental=%+v", full.Gate, incr.Gate)
	}
}

func TestWorkspaceDir(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"package-lock.json", "."},
		{"./package-lock.json", "."},
		{"packages/a/pnpm-lock.yaml", "packages/a"},
		{"services/b/Gemfile.lock", "services/b"},
		{"a/b/c/d/go.mod", "a/b/c/d"},
		{".github/workflows/ci.yml", ".github/workflows"},
	}
	for _, tc := range cases {
		if got := workspaceDir(tc.in); got != tc.want {
			t.Errorf("workspaceDir(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestComputeFileDigest(t *testing.T) {
	a := computeFileDigest([]byte("hello"))
	b := computeFileDigest([]byte("hello"))
	c := computeFileDigest([]byte("world"))
	if a != b {
		t.Fatal("same content must produce the same digest")
	}
	if a == c {
		t.Fatal("different content must produce different digests")
	}
	if len(a) != 64 {
		t.Fatalf("digest must be 64 hex chars, got %d", len(a))
	}
	// Known SHA-256 test vector.
	if computeFileDigest([]byte("")) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty-content digest does not match the SHA-256 test vector")
	}
}

func TestIncrementalScanOnlyNewFallsBack(t *testing.T) {
	dir := t.TempDir()
	writeMonorepoFixture(t, dir)

	baseOpts := func() Options {
		return Options{
			Root: dir, Offline: true,
			ScanVulns: true, ScanSecrets: true, ScanMisconfig: true,
		}
	}
	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}

	// OnlyNew + PriorReport must fall back to a full scan: baseline filtering
	// interacts with reused findings in ways that cannot be proven identical.
	opts := baseOpts()
	opts.PriorReport = &full
	opts.OnlyNew = true
	opts.BaselinePath = writeBaselineFile(t, dir, full)
	got, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if got.Incremental == nil || !strings.Contains(got.Incremental.FallbackReason, "only-new") {
		t.Fatalf("expected only-new fallback, got %+v", got.Incremental)
	}
}

func TestIncrementalScanWorkspaceCountsDoNotOverlap(t *testing.T) {
	dir := t.TempDir()
	web := filepath.Join(dir, "apps", "web")
	if err := os.MkdirAll(web, 0o755); err != nil {
		t.Fatal(err)
	}
	pkg := []byte(`{"name":"web","version":"1.0.0","dependencies":{"lodash":"4.17.20"}}`)
	lockV1 := []byte(`{
  "name": "web",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.20"}
  }
}`)
	if err := os.WriteFile(filepath.Join(web, "package.json"), pkg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(web, "package-lock.json"), lockV1, 0o600); err != nil {
		t.Fatal(err)
	}
	api := filepath.Join(dir, "services", "api")
	if err := os.MkdirAll(api, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(api, "go.mod"), []byte("module example.com/api\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	baseOpts := func() Options {
		return Options{Root: dir, Offline: true, ScanVulns: true}
	}
	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	lockV2 := []byte(`{
  "name": "web",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.21"}
  }
}`)
	if err := os.WriteFile(filepath.Join(web, "package-lock.json"), lockV2, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}
	info := incr.Incremental
	if info == nil || info.FallbackReason != "" {
		t.Fatalf("expected active incremental scan, got %+v", info)
	}
	if info.ReusedWorkspaces != 1 || info.RescannedWorkspaces != 1 {
		t.Fatalf("workspace counts = %+v, want 1 reused / 1 rescanned", info)
	}
	if info.ReusedFiles != 2 || info.RescannedFiles != 1 {
		t.Fatalf("file counts = %+v, want 2 reused / 1 rescanned", info)
	}
	fullAfter, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan after change: %v", err)
	}
	assertReportsIdentical(t, "workspace with manifest+lockfile: incremental vs full", fullAfter, incr)
}

func TestIncrementalScanReusesEmptyManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"empty","version":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	baseOpts := func() Options {
		return Options{Root: dir, Offline: true, ScanVulns: true}
	}
	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	if len(full.Packages) != 0 || len(full.Manifests) != 1 {
		t.Fatalf("unexpected full scan output packages=%d manifests=%v", len(full.Packages), full.Manifests)
	}
	opts := baseOpts()
	opts.PriorReport = &full
	incr, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental scan: %v", err)
	}
	info := incr.Incremental
	if info == nil || info.FallbackReason != "" {
		t.Fatalf("expected active incremental scan, got %+v", info)
	}
	if info.ReusedFiles != 1 || info.RescannedFiles != 0 {
		t.Fatalf("empty manifest counts = %+v, want reused=1 rescanned=0", info)
	}
	if info.ReusedWorkspaces != 1 || info.RescannedWorkspaces != 0 {
		t.Fatalf("empty manifest workspaces = %+v, want reused=1 rescanned=0", info)
	}
	assertReportsIdentical(t, "empty manifest: incremental vs full", full, incr)
}

func TestIncrementalScanReusesAndRescansMavenPOMs(t *testing.T) {
	dir := t.TempDir()
	parent := []byte(`<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>2.0.0</version>
  <packaging>pom</packaging>
  <properties><guice.version>4.2.3</guice.version></properties>
  <dependencyManagement><dependencies>
    <dependency>
      <groupId>com.google.inject</groupId>
      <artifactId>guice</artifactId>
      <version>${guice.version}</version>
    </dependency>
  </dependencies></dependencyManagement>
  <modules><module>core</module></modules>
</project>`)
	child := []byte(`<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <artifactId>core</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.google.inject</groupId>
      <artifactId>guice</artifactId>
    </dependency>
  </dependencies>
</project>`)
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), parent, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "core"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "core", "pom.xml"), child, 0o600); err != nil {
		t.Fatal(err)
	}
	baseOpts := func() Options {
		return Options{Root: dir, Offline: true, ScanVulns: true}
	}
	full, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan: %v", err)
	}
	// Unchanged POM tree reuses prior resolved packages.
	opts := baseOpts()
	opts.PriorReport = &full
	unchanged, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental unchanged scan: %v", err)
	}
	info := unchanged.Incremental
	if info == nil || info.FallbackReason != "" {
		t.Fatalf("expected active incremental scan, got %+v", info)
	}
	if info.ReusedFiles != 2 || info.RescannedFiles != 0 {
		t.Fatalf("pom counts = %+v, want 2 reused / 0 rescanned", info)
	}
	assertReportsIdentical(t, "pom unchanged: incremental vs full", full, unchanged)

	// Changing the parent property repo-wide rescans every POM and matches a full scan.
	changedParent := []byte(strings.ReplaceAll(string(parent), "4.2.3", "4.2.5"))
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), changedParent, 0o600); err != nil {
		t.Fatal(err)
	}
	opts = baseOpts()
	opts.PriorReport = &full
	changed, err := ScanDirectory(context.Background(), opts)
	if err != nil {
		t.Fatalf("incremental changed scan: %v", err)
	}
	info = changed.Incremental
	if info == nil || info.FallbackReason != "" {
		t.Fatalf("expected active incremental scan, got %+v", info)
	}
	if info.RescannedFiles != 2 {
		t.Fatalf("changed pom rescanned files = %d, want 2", info.RescannedFiles)
	}
	fullAfter, err := ScanDirectory(context.Background(), baseOpts())
	if err != nil {
		t.Fatalf("full scan after pom change: %v", err)
	}
	assertReportsIdentical(t, "pom changed: incremental vs full", fullAfter, changed)
}

func writeBaselineFile(t *testing.T, dir string, report Report) string {
	t.Helper()
	raw, err := RenderJSON(report)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
