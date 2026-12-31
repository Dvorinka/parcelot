package main

import (
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/buildinfo"
)

func TestVersionInfoString(t *testing.T) {
	oldVersion, oldCommit, oldBuildTime := buildinfo.Version, buildinfo.Commit, buildinfo.BuildTime
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit, buildinfo.BuildTime = oldVersion, oldCommit, oldBuildTime
	})
	buildinfo.Version = "2.4.0"
	buildinfo.Commit = "abcdef0123456789abcdef0123456789abcdef01"
	buildinfo.BuildTime = "2026-12-30T00:00:00Z"
	out := versionInfoString()
	for _, want := range []string{
		"parcelot-scan-worker v2.4.0 (abcdef0)",
		"version=2.4.0",
		"commit=abcdef0123456789abcdef0123456789abcdef01",
		"built_at=2026-12-30T00:00:00Z",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("version output missing %q: %s", want, out)
		}
	}
}
