package api

import (
	"strings"
	"testing"
)

func TestBuildScanPostureMessages(t *testing.T) {
	defaultBranch := buildScanPosture("main", "main", 0, false)
	if !defaultBranch.CountsTowardPosture || defaultBranch.Notice != "" {
		t.Fatalf("default branch posture = %+v", defaultBranch)
	}
	tag := buildScanPosture("v1.2.3", "", 0, true)
	if tag.CountsTowardPosture || tag.DefaultBranch != "main" || tag.Branch != "v1.2.3" {
		t.Fatalf("tag posture = %+v", tag)
	}
	if !strings.Contains(tag.Notice, "Latest scan is from branch v1.2.3; posture follows main.") {
		t.Fatalf("tag notice = %q", tag.Notice)
	}
	detached := buildScanPosture("HEAD", "trunk", 0, true)
	if !strings.Contains(detached.Notice, "Latest scan is from branch detached HEAD; posture follows trunk.") {
		t.Fatalf("detached notice = %q", detached.Notice)
	}
	pr := buildScanPosture("feature/x", "main", 7, true)
	if !strings.Contains(pr.Notice, "Latest scan is from branch feature/x; posture follows main.") || !strings.Contains(pr.Notice, "pull request #7") {
		t.Fatalf("pr notice = %q", pr.Notice)
	}
}
