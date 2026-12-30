//go:build dbtest

package store

import (
	"testing"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func TestPortfolioFindingsSuppressesNotAffectedRangeAndAssessmentsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "suppression-test", "active")

	base := ScanFinding{
		PackagePURL:    "pkg:golang/example.com/mod@v1.48.0",
		PackageName:    "example.com/mod",
		PackageVersion: "v1.48.0",
		Ecosystem:      "golang",
		SourcePath:     "go.mod",
	}
	withID := func(id, sev, rangeEval string) ScanFinding {
		f := base
		f.VulnerabilityID = id
		f.Severity = sev
		f.RangeEvaluation = rangeEval
		return f
	}
	findings := []ScanFinding{
		withID("GHSA-active", "HIGH", evidence.RangeConfirmedSemver),
		withID("GHSA-range-semver", "MEDIUM", evidence.RangeNotAffectedSemver),
		withID("GHSA-range-ecosystem", "MEDIUM", evidence.RangeNotAffectedEcosystem),
		withID("GHSA-vex-not-affected", "HIGH", evidence.RangeConfirmedSemver),
		withID("GHSA-vex-fixed", "LOW", evidence.RangeConfirmedSemver),
		withID("GHSA-vex-affected", "CRITICAL", evidence.RangeConfirmedSemver),
		withID("GHSA-vex-review", "MEDIUM", evidence.RangeConfirmedSemver),
	}
	run := seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, findings)

	upsert := func(id, state, justification string) {
		t.Helper()
		_, err := st.UpsertFindingAssessment(ctx, FindingAssessment{
			OrgID:           orgID,
			ProjectID:       project.ID,
			Fingerprint:     FindingFingerprint(base.PackagePURL, id, base.SourcePath),
			VulnerabilityID: id,
			PackagePURL:     base.PackagePURL,
			SourcePath:      base.SourcePath,
			State:           state,
			Justification:   justification,
			UpdatedBy:       &userID,
		})
		if err != nil {
			t.Fatalf("UpsertFindingAssessment(%s): %v", id, err)
		}
	}
	upsert("GHSA-vex-not-affected", "not_affected", "component_not_present")
	upsert("GHSA-vex-fixed", "fixed", "")
	upsert("GHSA-vex-affected", "affected", "")
	upsert("GHSA-vex-review", "under_investigation", "")

	projectFilter := PortfolioFindingsFilter{ProjectID: &project.ID, Limit: 100}
	rows, summary, total, err := st.PortfolioFindings(ctx, orgID, projectFilter)
	if err != nil {
		t.Fatalf("PortfolioFindings active: %v", err)
	}
	if total != 3 || summary.Total != 3 || len(rows) != 3 {
		t.Fatalf("active findings total=%d summary.total=%d len=%d, want 3: %+v", total, summary.Total, len(rows), summary)
	}
	if summary.Critical != 1 || summary.High != 1 || summary.Medium != 1 || summary.Low != 0 || summary.NotAffected != 4 {
		t.Fatalf("active summary severity/counts = %+v, want 1/1/1/0 and not_affected=4", summary)
	}
	for _, row := range rows {
		if !row.Active {
			t.Fatalf("active view returned suppressed finding: %+v", row)
		}
		if row.VulnerabilityID == "GHSA-range-semver" || row.VulnerabilityID == "GHSA-range-ecosystem" ||
			row.VulnerabilityID == "GHSA-vex-not-affected" || row.VulnerabilityID == "GHSA-vex-fixed" {
			t.Fatalf("suppressed finding leaked into active view: %+v", row)
		}
	}

	allRows, allSummary, allTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{
		ProjectID: &project.ID, IncludeSuppressed: true, Limit: 100,
	})
	if err != nil {
		t.Fatalf("PortfolioFindings include suppressed: %v", err)
	}
	if allTotal != 7 || allSummary.Total != 7 || len(allRows) != 7 || allSummary.NotAffected != 4 {
		t.Fatalf("include-suppressed total=%d summary=%+v len=%d, want 7 with not_affected=4", allTotal, allSummary, len(allRows))
	}
	byID := map[string]PortfolioFinding{}
	for _, row := range allRows {
		byID[row.VulnerabilityID] = row
	}
	if byID["GHSA-range-semver"].Active || byID["GHSA-range-semver"].RangeEvaluation != evidence.RangeNotAffectedSemver {
		t.Fatalf("semver range row not preserved: %+v", byID["GHSA-range-semver"])
	}
	if byID["GHSA-range-ecosystem"].Active || byID["GHSA-range-ecosystem"].RangeEvaluation != evidence.RangeNotAffectedEcosystem {
		t.Fatalf("ecosystem range row not preserved: %+v", byID["GHSA-range-ecosystem"])
	}
	if byID["GHSA-vex-not-affected"].Active || byID["GHSA-vex-not-affected"].AssessmentState != "not_affected" {
		t.Fatalf("not_affected assessment row not preserved: %+v", byID["GHSA-vex-not-affected"])
	}
	if byID["GHSA-vex-fixed"].Active || byID["GHSA-vex-fixed"].AssessmentState != "fixed" {
		t.Fatalf("fixed assessment row not preserved: %+v", byID["GHSA-vex-fixed"])
	}
	if !byID["GHSA-vex-affected"].Active || !byID["GHSA-vex-review"].Active || !byID["GHSA-active"].Active {
		t.Fatalf("active states marked inactive: %+v", allRows)
	}

	filtered, filteredSummary, filteredTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{
		ProjectID:         &project.ID,
		IncludeSuppressed: true,
		RangeEvaluations:  []string{evidence.RangeNotAffectedSemver},
		Limit:             100,
	})
	if err != nil {
		t.Fatalf("PortfolioFindings range filter: %v", err)
	}
	if filteredTotal != 1 || len(filtered) != 1 || filtered[0].VulnerabilityID != "GHSA-range-semver" ||
		filteredSummary.Total != 1 || filteredSummary.NotAffected != 1 {
		t.Fatalf("range_evaluation filter = total %d rows %+v summary %+v", filteredTotal, filtered, filteredSummary)
	}

	unassessed, unassessedSummary, unassessedTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{
		ProjectID:        &project.ID,
		AssessmentStates: []string{""},
		Limit:            100,
	})
	if err != nil {
		t.Fatalf("PortfolioFindings assessment filter: %v", err)
	}
	if unassessedTotal != 1 || len(unassessed) != 1 || unassessed[0].VulnerabilityID != "GHSA-active" || unassessedSummary.NotAffected != 2 {
		t.Fatalf("unassessed filter = total %d rows %+v summary %+v", unassessedTotal, unassessed, unassessedSummary)
	}
	assessedAffected, _, assessedAffectedTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{
		ProjectID:        &project.ID,
		AssessmentStates: []string{"affected"},
		Limit:            100,
	})
	if err != nil || assessedAffectedTotal != 1 || len(assessedAffected) != 1 || assessedAffected[0].VulnerabilityID != "GHSA-vex-affected" {
		t.Fatalf("affected filter = total %d rows %+v err=%v", assessedAffectedTotal, assessedAffected, err)
	}

	groups, pkgSummary, pkgTotal, err := st.PortfolioPackages(ctx, orgID, projectFilter)
	if err != nil {
		t.Fatalf("PortfolioPackages: %v", err)
	}
	if pkgTotal != 1 || len(groups) != 1 || groups[0].FindingCount != 3 || pkgSummary.Total != 3 {
		t.Fatalf("package summary = total %d summary %+v groups %+v, want 1 group with 3 active findings", pkgTotal, pkgSummary, groups)
	}

	portfolio, err := st.PortfolioReport(ctx, orgID)
	if err != nil {
		t.Fatalf("PortfolioReport: %v", err)
	}
	if portfolio.Summary.TotalFindings != 3 || portfolio.Summary.NotAffectedFindings != 4 ||
		portfolio.Summary.CriticalFindings != 1 || portfolio.Summary.HighFindings != 1 || portfolio.Summary.MediumFindings != 1 {
		t.Fatalf("portfolio report summary = %+v, want 3 active and 4 not affected", portfolio.Summary)
	}

	// Assessment transitions move a finding in and out of active counts.
	upsert("GHSA-active", "not_affected", "vulnerable_code_not_present")
	_, afterSuppress, afterSuppressTotal, err := st.PortfolioFindings(ctx, orgID, projectFilter)
	if err != nil {
		t.Fatalf("PortfolioFindings after assessment: %v", err)
	}
	if afterSuppressTotal != 2 || afterSuppress.NotAffected != 5 || afterSuppress.High != 0 {
		t.Fatalf("after not_affected assessment summary = %+v (total=%d), want 2 active / 5 not affected", afterSuppress, afterSuppressTotal)
	}
	upsert("GHSA-active", "affected", "")
	_, afterRestore, afterRestoreTotal, err := st.PortfolioFindings(ctx, orgID, projectFilter)
	if err != nil {
		t.Fatalf("PortfolioFindings after restore: %v", err)
	}
	if afterRestoreTotal != 3 || afterRestore.NotAffected != 4 || afterRestore.High != 1 {
		t.Fatalf("after affected assessment summary = %+v (total=%d), want 3 active / 4 not affected", afterRestore, afterRestoreTotal)
	}

	// Raw scan evidence still carries every finding and verdict.
	raw, err := st.ScanFindings(ctx, orgID, run.ID, 100, 0)
	if err != nil {
		t.Fatalf("ScanFindings: %v", err)
	}
	if len(raw) != 7 {
		t.Fatalf("raw scan findings len = %d, want 7", len(raw))
	}
	rawByID := map[string]ScanFinding{}
	for _, f := range raw {
		rawByID[f.VulnerabilityID] = f
	}
	if rawByID["GHSA-range-semver"].RangeEvaluation != evidence.RangeNotAffectedSemver ||
		rawByID["GHSA-range-ecosystem"].RangeEvaluation != evidence.RangeNotAffectedEcosystem {
		t.Fatalf("raw evidence lost not-affected range verdicts: %+v", rawByID)
	}
}
