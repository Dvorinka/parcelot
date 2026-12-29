package api

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

func TestAutomationHelpersLabelsSanitizationAndMarkdown(t *testing.T) {
	if got := sanitizeGitBranchSegment("@scope/My_Pkg.v1"); got != "@scope-my_pkg.v1" && got != "scope-my_pkg.v1" {
		if strings.Contains(got, "/") || got == "" {
			t.Fatalf("sanitizeGitBranchSegment produced unsafe ref %q", got)
		}
	}
	if got := sanitizeGitBranchSegment("///"); got != "dep" {
		t.Fatalf("sanitizeGitBranchSegment empty fallback=%q, want dep", got)
	}

	labels := buildAutomationLabels([]string{"security", "dependencies"}, "CRITICAL", true)
	joined := strings.Join(labels, ",")
	for _, want := range []string{"security", "dependencies", "parcelot", "severity:critical", "kev"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected label %q in %v", want, labels)
		}
	}

	epss := 0.875
	findings := []store.PortfolioFinding{
		{
			VulnerabilityID: "GHSA-9jj7-4m8r-rfcm",
			Summary:         "Memory-safety vulnerability in pgx",
			Severity:        "CRITICAL",
			FixedVersions:   []string{"5.9.0"},
			PackageName:     "github.com/jackc/pgx/v5",
			PackageVersion:  "v5.7.6",
			Ecosystem:       "golang",
			SourcePath:      "apps/backend/go.mod",
			KEVExploited:    true,
			MaxEPSS:         &epss,
			Fingerprint:     store.FindingFingerprint("pkg:golang/github.com/jackc/pgx/v5@v5.7.6", "GHSA-9jj7-4m8r-rfcm", "apps/backend/go.mod"),
		},
	}
	proj := store.Project{ID: uuid.New(), RepoFullName: "acme/app"}
	prBody := buildSecurityPRBody("https://parcelot.example", proj, "github.com/jackc/pgx/v5", "golang", "v5.7.6", "5.9.0", "apps/backend/go.mod", "apps/backend/go.mod", "updated", "pr:golang:pgx", findings, true)
	if !strings.Contains(prBody, "<!-- parcelot:pr-key:pr:golang:pgx -->") || !strings.Contains(prBody, "**CISA KEV**") || !strings.Contains(prBody, "GHSA-9jj7-4m8r-rfcm") {
		t.Fatalf("unexpected PR body:\n%s", prBody)
	}
	issBody := buildSecurityIssueBody("https://parcelot.example", proj, "pkg:golang:pgx:apps/backend/go.mod", findings, true)
	if !strings.Contains(issBody, "<!-- parcelot:issue-key:pkg:golang:pgx:apps/backend/go.mod -->") || !strings.Contains(issBody, "`5.9.0`") || !strings.Contains(issBody, "**CISA KEV**") {
		t.Fatalf("unexpected issue body:\n%s", issBody)
	}

	groupedBody := buildGroupedSecurityPRBody(
		"https://parcelot.example",
		proj,
		"golang",
		"pr:group:golang",
		[]GroupedPRPatchResult{{
			PackageName:    "github.com/jackc/pgx/v5",
			Ecosystem:      "golang",
			SourcePath:     "go.mod",
			ManifestPath:   "go.mod",
			CurrentVersion: "v5.7.6",
			TargetVersion:  "5.9.0",
			Note:           "updated github.com/jackc/pgx/v5 -> v5.9.0 in go.mod",
		}},
		[]GroupedPRSkipResult{{
			PackageName: "github.com/missing/pkg",
			Ecosystem:   "golang",
			SourcePath:  "go.mod",
			Reason:      "module not found directly in go.mod",
		}},
		findings,
		true,
	)
	if !strings.Contains(groupedBody, "<!-- parcelot:pr-key:pr:group:golang -->") ||
		!strings.Contains(groupedBody, "Updated Packages") ||
		!strings.Contains(groupedBody, "Skipped Packages") ||
		!strings.Contains(groupedBody, "github.com/missing/pkg") {
		t.Fatalf("unexpected grouped PR body:\n%s", groupedBody)
	}
}

func TestParcelotPRCommandPrefixes(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"@parcelot close", "close"},
		{"@parcelot: rebase", "rebase"},
		{"@Parcelot ignore", "ignore"},
		{"@parcelot close", "close"},
		{"@parcelot: rebase", "rebase"},
		{"@parcelot-other close", ""},
		{"please @parcelot close", ""},
	}
	for _, tc := range cases {
		if got := parseParcelotPRCommand(tc.body, "parcelot"); got != tc.want {
			t.Errorf("parseParcelotPRCommand(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
}
