package ingest

import (
	"strings"
	"testing"
)

func TestCorrelateMergesEngineEvidenceAndFlagsConflicts(t *testing.T) {
	findings := []EngineFinding{
		{
			SourceFormat: "sarif", EngineName: "semgrep", EngineVersion: "1.0", RuleID: "js.proto-pollution",
			Title: "Prototype pollution CVE-2026-12345", Severity: "HIGH", Message: "finding from semgrep",
			SourcePath: "src/app.js", StartLine: 42,
			Evidence: map[string]any{"package_purl": "pkg:npm/example@1.0.0", "raw_ref": "semgrep-raw"},
		},
		{
			SourceFormat: "sarif", EngineName: "gitleaks-alt", EngineVersion: "2.0", RuleID: "CWE-1321",
			Title: "CVE-2026-12345 in example", Severity: "CRITICAL", Message: "finding from second engine",
			SourcePath: "src/app.js", StartLine: 42,
			Evidence: map[string]any{"package_purl": "pkg:npm/example@1.0.0", "raw_ref": "second-raw"},
		},
		{
			SourceFormat: "generic", EngineName: "other-engine", RuleID: "XSS-1", Title: "CVE-2026-99999",
			Severity: "MEDIUM", SourcePath: "src/other.js", StartLine: 5,
			Evidence: map[string]any{"package_purl": "pkg:npm/other@2.0.0"},
		},
	}
	groups := Correlate(findings)
	if len(groups) != 2 {
		t.Fatalf("groups = %+v, want 2", groups)
	}
	var merged *CorrelationGroup
	for i := range groups {
		if groups[i].VulnerabilityID == "CVE-2026-12345" {
			merged = &groups[i]
		}
	}
	if merged == nil {
		t.Fatalf("missing merged CVE group: %+v", groups)
	}
	if len(merged.Evidence) != 2 || merged.Agreement != "conflicting" || merged.Severity != "CRITICAL" {
		t.Fatalf("merged group = %+v", merged)
	}
	if len(merged.Conflicts) != 1 || merged.Conflicts[0] == "" {
		t.Fatalf("conflicts = %v", merged.Conflicts)
	}
	// One logical finding per root cause; both engine evidence links survive.
	byEngine := map[string]EngineEvidence{}
	for _, ev := range merged.Evidence {
		byEngine[ev.EngineName] = ev
	}
	if byEngine["semgrep"].Evidence["raw_ref"] != "semgrep-raw" || byEngine["gitleaks-alt"].Evidence["raw_ref"] != "second-raw" {
		t.Fatalf("raw evidence overwritten: %+v", merged.Evidence)
	}
	if byEngine["semgrep"].RuleID != "js.proto-pollution" || byEngine["gitleaks-alt"].RuleID != "CWE-1321" {
		t.Fatalf("rule evidence lost: %+v", merged.Evidence)
	}
	// Deterministic output independent of input order.
	reversed := []EngineFinding{findings[2], findings[1], findings[0]}
	again := Correlate(reversed)
	if len(again) != len(groups) {
		t.Fatalf("non-deterministic correlation count: %+v vs %+v", again, groups)
	}
	found := false
	for _, g := range again {
		if g.VulnerabilityID == "CVE-2026-12345" && g.CorrelationKey == merged.CorrelationKey && len(g.Evidence) == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("non-deterministic correlation: %+v vs %+v", again, groups)
	}
}

func TestCorrelateAgreementAndDistinctRootCauses(t *testing.T) {
	agree := Correlate([]EngineFinding{
		{SourceFormat: "sarif", EngineName: "a", RuleID: "R1", Title: "CVE-2026-11111", Severity: "HIGH", SourcePath: "go.mod", StartLine: 1, Evidence: map[string]any{"package_purl": "pkg:golang/x@1.0.0"}},
		{SourceFormat: "sarif", EngineName: "b", RuleID: "R2", Title: "CVE-2026-11111", Severity: "high", SourcePath: "go.mod", StartLine: 1, Evidence: map[string]any{"package_purl": "pkg:golang/x@1.0.0"}},
	})
	if len(agree) != 1 || agree[0].Agreement != "unanimous" || len(agree[0].Conflicts) != 0 || len(agree[0].Evidence) != 2 {
		t.Fatalf("agreeing group = %+v", agree)
	}
	// Same CVE in two different packages must not collapse into one root cause.
	distinct := Correlate([]EngineFinding{
		{SourceFormat: "sarif", EngineName: "a", RuleID: "R1", Title: "CVE-2026-11111", Severity: "HIGH", SourcePath: "a", StartLine: 1, Evidence: map[string]any{"package_purl": "pkg:npm/a@1.0.0"}},
		{SourceFormat: "sarif", EngineName: "b", RuleID: "R2", Title: "CVE-2026-11111", Severity: "HIGH", SourcePath: "b", StartLine: 1, Evidence: map[string]any{"package_purl": "pkg:npm/b@1.0.0"}},
	})
	if len(distinct) != 2 {
		t.Fatalf("distinct packages collapsed: %+v", distinct)
	}
}

func TestCorrelationIdentityAndIndependentEngines(t *testing.T) {
	a := EngineFinding{EngineName: "first", RuleID: "A", SourcePath: "file", StartLine: 1, Severity: "medium"}
	b := a
	b.EngineName, b.RuleID = "second", "B"
	if groups := Correlate([]EngineFinding{a, b}); len(groups) != 2 {
		t.Fatalf("unrelated rules combined: %+v", groups)
	}
	b.RuleID = a.RuleID
	if groups := Correlate([]EngineFinding{a, b}); len(groups) != 1 || groups[0].Agreement != "unanimous" {
		t.Fatalf("same rule failed: %+v", groups)
	}
	b.EngineName = a.EngineName
	if groups := Correlate([]EngineFinding{a, b}); len(groups) != 1 || groups[0].Agreement != "single" || len(groups[0].Evidence) != 2 {
		t.Fatalf("same engine counted twice: %+v", groups)
	}
	a.Properties = map[string]any{"image_digest": "sha256:" + strings.Repeat("a", 64)}
	b.Properties = map[string]any{"image_digest": "sha256:" + strings.Repeat("b", 64)}
	if groups := Correlate([]EngineFinding{a, b}); len(groups) != 2 {
		t.Fatalf("different images merged: %+v", groups)
	}
}
