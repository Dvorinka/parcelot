package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestDetectCIMetadataNamesDetachedTag(t *testing.T) {
	for _, key := range []string{
		"GITHUB_ACTIONS", "GITHUB_REF", "GITHUB_REF_NAME", "GITHUB_SHA", "GITHUB_REPOSITORY",
		"KERN_CI", "KERN_RUN_ID", "GITLAB_CI",
	} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/tag\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("init", "-q")
	runGit("add", "go.mod")
	runGit("commit", "-qm", "init")
	runGit("tag", "v1.2.3")
	runGit("checkout", "-q", "v1.2.3")
	meta := detectCIMetadata(dir, "", "", "", "")
	if meta.Branch != "v1.2.3" {
		t.Fatalf("detached tag branch = %q, want v1.2.3", meta.Branch)
	}
}
