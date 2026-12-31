package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/policy"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestBuildGateTextsReferencesSpecificGateAndPublicAvailability(t *testing.T) {
	evalID := uuid.New()
	project := store.Project{ID: uuid.New(), RepoFullName: "acme/app"}
	violRaw, _ := json.Marshal([]policy.Violation{{
		Kind: "severity_threshold", Level: "violation", Detail: "finding CVE-2026-1111 in kev-pkg",
		Package: "kev-pkg", Severity: "CRITICAL", VulnID: "CVE-2026-1111",
	}})
	ev := store.PolicyEvaluation{
		ID: evalID, CommitSHA: strings.Repeat("ab", 20), Verdict: "fail", PolicyRevision: 2,
		ViolationCount: 1, Violations: violRaw, PRNumber: 42, PRURL: "https://github.com/acme/app/pull/42",
		PRTitle: "bump kev-pkg", PRState: "open", PRAuthor: "octocat", PRBaseRef: "main", PRHeadRef: "fix",
	}
	_, summary, text := buildGateTexts(true, ev, project, "https://parcelot.example", true)
	if !strings.Contains(text, "/gates/"+evalID.String()) {
		t.Fatalf("gate text must link to the specific evaluation: %s", text)
	}
	if strings.Contains(text, "/projects/"+project.ID.String()) {
		t.Fatalf("gate text must not fall back to the generic project URL: %s", text)
	}
	if !strings.Contains(text, "Pull request: #42") || !strings.Contains(summary, "PR #42") {
		t.Fatalf("gate text must reference the pull request: summary=%q text=%q", summary, text)
	}
	if strings.Contains(text, "sign-in required") || !strings.Contains(text, "(public view enabled)") {
		t.Fatalf("public-enabled gate link note wrong: %s", text)
	}
	if strings.Contains(text, "CVE-2026-1111") || strings.Contains(text, "kev-pkg") || strings.Contains(text, "bump kev-pkg") || strings.Contains(summary, "CVE-") {
		t.Fatalf("confidential gate text leaked detail: %q / %q", summary, text)
	}
	_, _, restricted := buildGateTexts(true, ev, project, "https://parcelot.example", false)
	if !strings.Contains(restricted, "(sign-in required)") {
		t.Fatalf("disabled public view must keep sign-in note: %s", restricted)
	}
	// A synthetic evaluation without an ID keeps the project fallback for old tests.
	_, _, fallback := buildGateTexts(false, store.PolicyEvaluation{CommitSHA: ev.CommitSHA, Verdict: "pass"}, project, "https://parcelot.example", false)
	if !strings.Contains(fallback, "/projects/"+project.ID.String()) {
		t.Fatalf("fallback link missing: %s", fallback)
	}
}
