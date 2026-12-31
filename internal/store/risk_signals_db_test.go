//go:build dbtest

package store

import (
	"errors"
	"testing"

	"github.com/dvorinka/parcelot/internal/risk"
)

func TestRiskSignalsRoundTripUpsertAndIsolationDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, _ := newDBTestOrgAndUser(t, st, ctx)
	orgB, _ := newDBTestOrgAndUser(t, st, ctx)

	sig := risk.Signal{
		SignalID:    "pkg.install-script.network",
		SubjectType: risk.SubjectTypePackage,
		SubjectKey:  "pkg:npm/example@1.0.0",
		Severity:    risk.SeverityHigh,
		Confidence:  risk.ConfidenceMedium,
		Title:       "Install script makes a network request",
		Explanation: "The postinstall hook downloads an executable.",
		License:     "MIT",
		Detail:      map[string]any{"hook": "postinstall", "host": "example.invalid"},
		Evidence: []risk.EvidenceLink{
			{EvidenceType: risk.EvidenceArtifact, EvidenceRef: "sha256:abc", Description: "Static archive analysis"},
			{EvidenceType: risk.EvidenceURL, EvidenceRef: "https://example.invalid/advisory", Description: "Advisory page"},
			{EvidenceType: risk.EvidenceArtifact, EvidenceRef: "sha256:abc", Description: "duplicate link"},
		},
	}
	stored, err := st.UpsertRiskSignal(ctx, orgA, sig)
	if err != nil {
		t.Fatalf("UpsertRiskSignal: %v", err)
	}
	if stored.ID.String() == "00000000-0000-0000-0000-000000000000" || stored.SignalVersion != risk.DefaultSignalVersion {
		t.Fatalf("stored signal = %+v", stored)
	}
	if len(stored.Evidence) != 2 {
		t.Fatalf("stored evidence = %d, want 2 deduplicated links", len(stored.Evidence))
	}
	for _, link := range stored.Evidence {
		if link.ID.String() == "00000000-0000-0000-0000-000000000000" || link.CreatedAt.IsZero() {
			t.Fatalf("evidence link missing identity: %+v", link)
		}
	}

	rows, total, err := st.ListRiskSignals(ctx, orgA, RiskSignalFilter{
		SubjectType: risk.SubjectTypePackage,
		SubjectKey:  sig.SubjectKey,
		SignalID:    sig.SignalID,
		Limit:       10,
	})
	if err != nil {
		t.Fatalf("ListRiskSignals: %v", err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != stored.ID {
		t.Fatalf("listed signals total=%d rows=%+v", total, rows)
	}
	if rows[0].Detail["hook"] != "postinstall" || len(rows[0].Evidence) != 2 {
		t.Fatalf("listed signal detail/evidence = %+v", rows[0])
	}

	// Same unique key updates in place and replaces evidence links.
	sig.Severity = risk.SeverityCritical
	sig.Evidence = []risk.EvidenceLink{{EvidenceType: risk.EvidenceFinding, EvidenceRef: "finding-1", Description: "Matched finding"}}
	updated, err := st.UpsertRiskSignal(ctx, orgA, sig)
	if err != nil {
		t.Fatalf("UpsertRiskSignal update: %v", err)
	}
	if updated.ID != stored.ID || updated.Severity != risk.SeverityCritical {
		t.Fatalf("updated signal = %+v, want same id %s", updated, stored.ID)
	}
	rows, total, err = st.ListRiskSignals(ctx, orgA, RiskSignalFilter{SubjectKey: sig.SubjectKey})
	if err != nil || total != 1 || len(rows) != 1 || len(rows[0].Evidence) != 1 || rows[0].Evidence[0].EvidenceRef != "finding-1" {
		t.Fatalf("after update total=%d rows=%+v err=%v", total, rows, err)
	}

	// Tenant isolation: org B sees nothing and cannot fetch org A's signal.
	if rowsB, totalB, err := st.ListRiskSignals(ctx, orgB, RiskSignalFilter{}); err != nil || totalB != 0 || len(rowsB) != 0 {
		t.Fatalf("org B list total=%d rows=%+v err=%v", totalB, rowsB, err)
	}
	if _, err := st.RiskSignalByID(ctx, orgB, stored.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("org B RiskSignalByID error = %v, want ErrNotFound", err)
	}
	byID, err := st.RiskSignalByID(ctx, orgA, stored.ID)
	if err != nil || byID.SignalID != sig.SignalID || len(byID.Evidence) != 1 {
		t.Fatalf("RiskSignalByID = %+v err=%v", byID, err)
	}

	// Invalid signals and filters fail explicitly.
	bad := risk.Signal{SignalID: "Bad ID", SubjectType: risk.SubjectTypePackage, SubjectKey: "x", License: "MIT"}
	if _, err := st.UpsertRiskSignal(ctx, orgA, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid upsert error = %v, want ErrInvalid", err)
	}
	if _, _, err := st.ListRiskSignals(ctx, orgA, RiskSignalFilter{SubjectType: "host"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid filter error = %v, want ErrInvalid", err)
	}
}

func TestLegacyScanFindingMetadataDefaultsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "risk-meta", "active")

	purl := "pkg:golang/example.com/mod@v1.0.0"
	run := seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "CVE-2026-4001", Severity: "HIGH",
			PackagePURL: purl, PackageName: "example.com/mod", PackageVersion: "v1.0.0",
			Ecosystem: "golang", SourcePath: "go.mod",
		},
		{
			VulnerabilityID: "MAL-2026-4002", Severity: "CRITICAL", FindingKind: risk.FindingKindArtifactMalware,
			ReachabilityTier: risk.ReachabilityTierRuntime, SourceProvenance: map[string]any{"engine": "yara", "rule": "fixture"},
			PackagePURL: purl, PackageName: "example.com/mod", PackageVersion: "v1.0.0",
			Ecosystem: "golang", SourcePath: "go.mod",
		},
	})
	findings, err := st.ScanFindings(ctx, orgID, run.ID, 10, 0)
	if err != nil {
		t.Fatalf("ScanFindings: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(findings))
	}
	byID := map[string]ScanFinding{}
	for _, f := range findings {
		byID[f.VulnerabilityID] = f
	}
	legacy := byID["CVE-2026-4001"]
	if legacy.FindingKind != risk.FindingKindDependencyVulnerability || legacy.ReachabilityTier != risk.ReachabilityTierDependency {
		t.Fatalf("legacy metadata = %+v", legacy)
	}
	if legacy.SourceProvenance == nil || len(legacy.SourceProvenance) != 0 {
		t.Fatalf("legacy provenance = %#v, want empty object", legacy.SourceProvenance)
	}
	if legacy.EvidenceQuality.FindingKind != risk.FindingKindDependencyVulnerability || legacy.EvidenceQuality.ReachabilityTier != risk.ReachabilityTierDependency {
		t.Fatalf("legacy evidence quality metadata = %+v", legacy.EvidenceQuality)
	}
	malware := byID["MAL-2026-4002"]
	if malware.FindingKind != risk.FindingKindArtifactMalware || malware.ReachabilityTier != risk.ReachabilityTierRuntime {
		t.Fatalf("explicit metadata = %+v", malware)
	}
	if malware.SourceProvenance["engine"] != "yara" || malware.SourceProvenance["rule"] != "fixture" {
		t.Fatalf("explicit provenance = %#v", malware.SourceProvenance)
	}

	list, _, total, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Limit: 10})
	if err != nil {
		t.Fatalf("PortfolioFindings: %v", err)
	}
	if total != 2 || len(list) != 2 {
		t.Fatalf("portfolio total=%d len=%d", total, len(list))
	}
	portfolioByID := map[string]PortfolioFinding{}
	for _, f := range list {
		portfolioByID[f.VulnerabilityID] = f
	}
	if got := portfolioByID["CVE-2026-4001"]; got.FindingKind != risk.FindingKindDependencyVulnerability || got.ReachabilityTier != risk.ReachabilityTierDependency || len(got.SourceProvenance) != 0 {
		t.Fatalf("portfolio legacy metadata = %+v", got)
	}
	if got := portfolioByID["MAL-2026-4002"]; got.FindingKind != risk.FindingKindArtifactMalware || got.ReachabilityTier != risk.ReachabilityTierRuntime || got.SourceProvenance["engine"] != "yara" {
		t.Fatalf("portfolio explicit metadata = %+v", got)
	}
}
