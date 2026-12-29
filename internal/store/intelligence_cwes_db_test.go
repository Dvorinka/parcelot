//go:build dbtest

package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func TestIntelligenceCWEsPersistFilterAndMatchSignalsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "cwe-match", "active")
	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{{
		VulnerabilityID: "CVE-2026-42424",
		Summary:         "CWE test finding",
		Severity:        "HIGH",
		PackagePURL:     "pkg:golang/example.com/cwe@v1.0.0",
		PackageName:     "example.com/cwe",
		PackageVersion:  "v1.0.0",
		Ecosystem:       "golang",
		SourcePath:      "go.mod",
		RangeEvaluation: evidence.RangeConfirmedSemver,
		Reachability:    "reachable",
		FixedVersions:   []string{"1.0.1"},
	}})
	src, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "cisa-kev", Name: "CISA KEV", UpstreamURL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
		License: "CC0-1.0", Attribution: "CISA", RedistributionClass: "green", Transformer: "parcelot-intel-kev", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource: %v", err)
	}
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, []IntelligenceItemInput{{
		ExternalID: "CVE-2026-42424", CWEs: []string{"CWE-79", "CWE-89"}, KEVExploited: true,
		Raw: json.RawMessage(`{"fixture":"cwe"}`), RawSHA256: strings.Repeat("c", 64),
	}}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems: %v", err)
	}
	if err := st.RebuildIntelligenceMatchesForSource(ctx, orgID, src.ID); err != nil {
		t.Fatalf("RebuildIntelligenceMatchesForSource: %v", err)
	}

	items, _, total, err := st.IntelligenceItemsFiltered(ctx, orgID, IntelligenceItemsFilter{
		Source: "cisa-kev", Query: "CWE-79", Limit: 10,
	})
	if err != nil {
		t.Fatalf("IntelligenceItemsFiltered: %v", err)
	}
	if total != 1 || len(items) != 1 || len(items[0].CWEs) != 2 || items[0].CWEs[0] != "CWE-79" || items[0].CWEs[1] != "CWE-89" {
		t.Fatalf("filtered items total=%d items=%+v, want CWE-79/CWE-89 record", total, items)
	}

	matches, _, matchTotal, err := st.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID: &project.ID, EPSSHighThreshold: 0.5, Limit: 10,
	})
	if err != nil {
		t.Fatalf("IntelligenceMatchesFiltered: %v", err)
	}
	if matchTotal != 1 || len(matches) != 1 {
		t.Fatalf("matches total=%d len=%d, want 1", matchTotal, len(matches))
	}
	var signals []IntelligenceSignal
	if err := json.Unmarshal(matches[0].Signals, &signals); err != nil {
		t.Fatalf("decode signals: %v (%s)", err, matches[0].Signals)
	}
	if len(signals) != 1 || len(signals[0].CWEs) != 2 || signals[0].CWEs[0] != "CWE-79" {
		t.Fatalf("signal CWEs = %+v, want CWE-79/CWE-89", signals)
	}
	cweMatches, _, cweTotal, err := st.IntelligenceMatchesFiltered(ctx, orgID, IntelligenceMatchFilter{
		ProjectID: &project.ID, Query: "CWE-79", EPSSHighThreshold: 0.5, Limit: 10,
	})
	if err != nil || cweTotal != 1 || len(cweMatches) != 1 {
		t.Fatalf("CWE-filtered matches total=%d len=%d err=%v, want 1", cweTotal, len(cweMatches), err)
	}

	findings, _, _, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{ProjectID: &project.ID, Limit: 10})
	if err != nil {
		t.Fatalf("PortfolioFindings: %v", err)
	}
	if len(findings) != 1 || findings[0].EvidenceQuality.Verification != "verified" || findings[0].EvidenceQuality.Grade < 3 {
		t.Fatalf("portfolio finding quality = %+v", findings[0].EvidenceQuality)
	}
	if len(findings[0].CWEs) != 2 || findings[0].CWEs[0] != "CWE-79" || findings[0].CWEs[1] != "CWE-89" {
		t.Fatalf("portfolio finding CWEs = %v, want [CWE-79 CWE-89]", findings[0].CWEs)
	}
}
