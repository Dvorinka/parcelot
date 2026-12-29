package reports

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/store"
)

func TestUnsupportedClaimsDetectsAbsoluteAssertionsAndHonorsQualifiers(t *testing.T) {
	cases := []struct {
		text string
		want int
	}{
		{"This product is fully compliant.", 1},
		{"The service is 100% secure and unhackable.", 2},
		{"There are no vulnerabilities in this release.", 1},
		{"The system does not claim to be fully compliant.", 0},
		{"An empty result does not mean no risk.", 0},
		{`The scanner says "100% secure" in an advisory title.`, 0},
		{"Evidence was verified by an independent range check.", 0},
	}
	for _, tc := range cases {
		got := UnsupportedClaims(tc.text)
		if len(got) != tc.want {
			t.Fatalf("UnsupportedClaims(%q) = %+v, want %d", tc.text, got, tc.want)
		}
	}
	if err := GuardNarrative("This report is fully compliant."); err == nil {
		t.Fatal("GuardNarrative accepted an absolute claim")
	}
	if err := GuardNarrative("This report describes recorded evidence only and is not proof of absence of risk."); err != nil {
		t.Fatalf("GuardNarrative rejected qualified narrative: %v", err)
	}
}

func TestNeutralizeMarkdownHeadingInjectionAndInlineEscaping(t *testing.T) {
	in := "# Injected heading\nnormal\n====\nline with | pipe and <script>"
	out := NeutralizeMarkdownHeadingInjection(in)
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") && !strings.HasPrefix(strings.TrimSpace(line), `\#`) {
			t.Fatalf("heading injection not neutralized: %q", out)
		}
	}
	if !strings.Contains(out, `\====`) {
		t.Fatalf("setext underline not neutralized: %q", out)
	}
	inline := SafeMarkdownInline("pkg | evil\n<script>")
	if strings.Contains(strings.ReplaceAll(inline, `\|`, ""), "|") || strings.Contains(inline, "<") || strings.Contains(inline, "\n") {
		t.Fatalf("inline sanitizer left unsafe characters: %q", inline)
	}
	if SafeMarkdownURL("javascript:alert(1)") != "" || SafeMarkdownURL("https://example.com/a b") != "" {
		t.Fatal("unsafe markdown URL accepted")
	}
}

func TestProjectReportMarkdownIncludesEvidenceQualityAndNeutralizesUntrustedText(t *testing.T) {
	report := BuildProjectReport(
		store.Project{ID: uuid.MustParse("00000000-0000-4000-8000-000000000001"), Slug: "demo", Name: "demo\n# Injected", RepoFullName: "org/demo", DefaultBranch: "main", Status: "active"},
		nil, nil, nil, nil, nil,
		[]store.ScanFinding{{
			VulnerabilityID: "CVE-2026-12345", Summary: "1. Do not use <script> | fully compliant",
			Severity: "HIGH", PackageName: "pkg", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
			RangeEvaluation: "confirmed_semver_range", Reachability: "reachable", FixedVersions: []string{"1.0.1"},
		}},
		nil, nil, time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
	)
	md, err := ProjectReportMarkdown(report)
	if err != nil {
		t.Fatalf("ProjectReportMarkdown: %v", err)
	}
	text := string(md)
	if !strings.Contains(text, "L3 verified") || !strings.Contains(text, "Evidence grades") || !strings.Contains(text, "does not prove") {
		t.Fatalf("markdown report missing evidence content:\n%s", text)
	}
	if strings.Contains(text, "\n# Injected") || strings.Contains(text, "<script>") {
		t.Fatalf("untrusted markdown not neutralized:\n%s", text)
	}
	if strings.Contains(text, "| 1. Do not use") {
		t.Fatalf("untrusted pipe escaped incorrectly:\n%s", text)
	}
}
