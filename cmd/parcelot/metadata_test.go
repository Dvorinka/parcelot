package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/ciscan"
)

func clearCIEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"GITHUB_ACTIONS", "GITHUB_REF", "GITHUB_REF_NAME", "GITHUB_SHA", "GITHUB_REPOSITORY",
		"GITHUB_SERVER_URL", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_STEP_SUMMARY",
		"GITLAB_CI", "CI_PROJECT_PATH", "CI_PROJECT_URL", "CI_COMMIT_REF_NAME", "CI_COMMIT_SHA",
		"CI_PIPELINE_URL", "CI_JOB_ID",
		"PARCELOT_CI_SOURCE", "PARCELOT_CI_REPOSITORY", "PARCELOT_CI_BRANCH", "PARCELOT_CI_COMMIT_SHA",
		"PARCELOT_CI_RUN_ID", "PARCELOT_CI_RUN_URL", "PARCELOT_CI_PR_NUMBER", "PARCELOT_CI_STEP_SUMMARY",
		"KERN_CI", "KERN_RUN_ID", "KERN_REPOSITORY", "KERN_BRANCH", "KERN_SHA", "KERN_STEP_SUMMARY",
	} {
		t.Setenv(key, "")
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestDetectCIMetadataNamesDetachedTag(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/tag\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "add", "go.mod")
	runGit(t, dir, "commit", "-qm", "init")
	runGit(t, dir, "tag", "v1.2.3")
	runGit(t, dir, "checkout", "-q", "v1.2.3")
	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.Branch != "v1.2.3" {
		t.Fatalf("detached tag branch = %q, want v1.2.3", meta.Branch)
	}
}

func TestDetectCIMetadataGitHubActions(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	sha := strings.Repeat("a", 40)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/widgets")
	t.Setenv("GITHUB_REF_NAME", "main")
	t.Setenv("GITHUB_REF", "refs/pull/42/merge")
	t.Setenv("GITHUB_SHA", sha)
	t.Setenv("GITHUB_SERVER_URL", "https://github.example.invalid/")
	t.Setenv("GITHUB_RUN_ID", "12345")
	t.Setenv("GITHUB_RUN_ATTEMPT", "2")

	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.CISource != "github-actions" || meta.Provider != "github" {
		t.Fatalf("source/provider = %q/%q, want github-actions/github", meta.CISource, meta.Provider)
	}
	if meta.RepoFullName != "acme/widgets" || meta.RepoURL != "https://github.example.invalid/acme/widgets" {
		t.Fatalf("repo = %q/%q", meta.RepoFullName, meta.RepoURL)
	}
	if meta.Branch != "main" || meta.CommitSHA != sha || meta.PRNumber != 42 {
		t.Fatalf("branch/sha/pr = %q/%q/%d", meta.Branch, meta.CommitSHA, meta.PRNumber)
	}
	if meta.RunURL != "https://github.example.invalid/acme/widgets/actions/runs/12345" {
		t.Fatalf("run url = %q", meta.RunURL)
	}
	if meta.IdempotencyKey != "gha-12345-2" {
		t.Fatalf("idempotency key = %q, want gha-12345-2", meta.IdempotencyKey)
	}
}

func TestDetectCIMetadataGitLabCI(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	sha := strings.Repeat("b", 40)
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_PROJECT_PATH", "group/project")
	t.Setenv("CI_PROJECT_URL", "https://gitlab.example.invalid/group/project")
	t.Setenv("CI_COMMIT_REF_NAME", "develop")
	t.Setenv("CI_COMMIT_SHA", sha)
	t.Setenv("CI_PIPELINE_URL", "https://gitlab.example.invalid/group/project/-/pipelines/77")
	t.Setenv("CI_JOB_ID", "99")

	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.CISource != "gitlab-ci" || meta.Provider != "gitlab" {
		t.Fatalf("source/provider = %q/%q, want gitlab-ci/gitlab", meta.CISource, meta.Provider)
	}
	if meta.RepoFullName != "group/project" || meta.RepoURL != "https://gitlab.example.invalid/group/project" {
		t.Fatalf("repo = %q/%q", meta.RepoFullName, meta.RepoURL)
	}
	if meta.Branch != "develop" || meta.CommitSHA != sha {
		t.Fatalf("branch/sha = %q/%q", meta.Branch, meta.CommitSHA)
	}
	if meta.RunURL != "https://gitlab.example.invalid/group/project/-/pipelines/77" {
		t.Fatalf("run url = %q", meta.RunURL)
	}
	if meta.IdempotencyKey != "gitlab-99" {
		t.Fatalf("idempotency key = %q, want gitlab-99", meta.IdempotencyKey)
	}
}

func TestDetectCIMetadataParcelotContract(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	sha := strings.Repeat("c", 40)
	t.Setenv("PARCELOT_CI_SOURCE", "buildkite")
	t.Setenv("PARCELOT_CI_REPOSITORY", "acme/widgets")
	t.Setenv("PARCELOT_CI_BRANCH", "release/1.2")
	t.Setenv("PARCELOT_CI_COMMIT_SHA", sha)
	t.Setenv("PARCELOT_CI_RUN_ID", "run-7")
	t.Setenv("PARCELOT_CI_RUN_URL", "https://ci.example.invalid/runs/7")
	t.Setenv("PARCELOT_CI_PR_NUMBER", "17")

	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.CISource != "buildkite" || meta.Provider != "ci" {
		t.Fatalf("source/provider = %q/%q, want buildkite/ci", meta.CISource, meta.Provider)
	}
	if meta.RepoFullName != "acme/widgets" || meta.Branch != "release/1.2" || meta.CommitSHA != sha {
		t.Fatalf("repo/branch/sha = %q/%q/%q", meta.RepoFullName, meta.Branch, meta.CommitSHA)
	}
	if meta.RunURL != "https://ci.example.invalid/runs/7" || meta.PRNumber != 17 {
		t.Fatalf("run url/pr = %q/%d", meta.RunURL, meta.PRNumber)
	}
	if meta.IdempotencyKey != "parcelot-ci-run-7" {
		t.Fatalf("idempotency key = %q, want parcelot-ci-run-7", meta.IdempotencyKey)
	}
}

func TestDetectCIMetadataParcelotContractDefaultsAndOverrides(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	t.Setenv("PARCELOT_CI_REPOSITORY", "acme/widgets")
	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.CISource != "parcelot-ci" {
		t.Fatalf("source = %q, want parcelot-ci when contract metadata is present", meta.CISource)
	}
	if meta.RepoFullName != "acme/widgets" {
		t.Fatalf("repo = %q", meta.RepoFullName)
	}

	clearCIEnv(t)
	sha := strings.Repeat("d", 40)
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/default")
	t.Setenv("GITHUB_REF_NAME", "main")
	t.Setenv("GITHUB_SHA", sha)
	t.Setenv("PARCELOT_CI_SOURCE", "buildkite")
	t.Setenv("PARCELOT_CI_BRANCH", "release/2")
	t.Setenv("PARCELOT_CI_RUN_ID", "run-9")
	meta = detectCIMetadata(dir, "flag/repo", "gitlab", "flag-branch", strings.Repeat("e", 40))
	if meta.CISource != "buildkite" {
		t.Fatalf("source = %q, want buildkite", meta.CISource)
	}
	if meta.Provider != "gitlab" || meta.RepoFullName != "flag/repo" || meta.Branch != "flag-branch" || meta.CommitSHA != strings.Repeat("e", 40) {
		t.Fatalf("flags did not win: %+v", meta)
	}
	if meta.IdempotencyKey != "parcelot-ci-run-9" {
		t.Fatalf("idempotency key = %q", meta.IdempotencyKey)
	}
}

func TestDetectCIMetadataIgnoresKernVariables(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	t.Setenv("KERN_CI", "true")
	t.Setenv("KERN_RUN_ID", "kern-run-1")
	t.Setenv("KERN_REPOSITORY", "acme/kern-repo")
	t.Setenv("KERN_BRANCH", "kern-branch")
	t.Setenv("KERN_SHA", strings.Repeat("f", 40))

	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.CISource != "parcelot-cli" {
		t.Fatalf("source = %q, want parcelot-cli", meta.CISource)
	}
	if meta.RepoFullName == "acme/kern-repo" || meta.Branch == "kern-branch" || meta.CommitSHA == strings.Repeat("f", 40) {
		t.Fatalf("KERN metadata leaked into detection: %+v", meta)
	}
	if meta.RunURL != "" || meta.IdempotencyKey != "" || meta.PRNumber != 0 {
		t.Fatalf("KERN run metadata leaked into detection: %+v", meta)
	}
}

func TestCIScanContractMetadataAndStepSummaries(t *testing.T) {
	clearCIEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"fixture","version":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("c", 40)
	out := filepath.Join(t.TempDir(), "report.json")
	ghaSummary := filepath.Join(t.TempDir(), "github-summary.md")
	parcelotSummary := filepath.Join(t.TempDir(), "parcelot-summary.md")
	kernSummary := filepath.Join(t.TempDir(), "kern-summary.md")
	t.Setenv("PARCELOT_CI_SOURCE", "buildkite")
	t.Setenv("PARCELOT_CI_REPOSITORY", "acme/widgets")
	t.Setenv("PARCELOT_CI_BRANCH", "release/1.2")
	t.Setenv("PARCELOT_CI_COMMIT_SHA", sha)
	t.Setenv("PARCELOT_CI_RUN_ID", "run-7")
	t.Setenv("GITHUB_STEP_SUMMARY", ghaSummary)
	t.Setenv("PARCELOT_CI_STEP_SUMMARY", parcelotSummary)
	t.Setenv("KERN_STEP_SUMMARY", kernSummary)

	if err := runCIScan([]string{"--offline", "--quiet", "--json", out, dir}); err != nil {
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
	if report.Repo != "acme/widgets" || report.Branch != "release/1.2" || report.CommitSHA != sha {
		t.Fatalf("report metadata = %q/%q/%q", report.Repo, report.Branch, report.CommitSHA)
	}
	for _, path := range []string{ghaSummary, parcelotSummary} {
		md, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read step summary %s: %v", path, err)
		}
		if !strings.Contains(string(md), "Parcelot Security Scan") {
			t.Fatalf("step summary %s missing header: %q", path, md)
		}
	}
	if _, err := os.Stat(kernSummary); !os.IsNotExist(err) {
		t.Fatalf("unexpected KERN_STEP_SUMMARY write: %v", err)
	}
}
