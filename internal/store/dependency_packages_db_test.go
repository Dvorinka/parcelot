//go:build dbtest

package store

import (
	"testing"
	"time"
)

func TestDependencyPackagesFilteredGroupsVersionsSprawlAndSummary(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "pkg-group-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "pkg-group-b", "active")
	now := time.Now().UTC()

	seedSnapshotDependencies(t, st, ctx, orgID, projA.ID, now, "package.json", "npm", []DependencyOccurrenceInput{
		{Ecosystem: "npm", Name: "shared", Version: "1.0.0", PURL: "pkg:npm/shared@1.0.0", Relationship: "direct", Scope: "runtime", Locator: "shared@1.0.0", Parser: "package-lock.json"},
		{Ecosystem: "npm", Name: "single", Version: "1.0.0", PURL: "pkg:npm/single@1.0.0", Relationship: "direct", Scope: "runtime", Locator: "single@1.0.0", Parser: "package-lock.json"},
		{Ecosystem: "pypi", Name: "requests", Version: "2.20.0", PURL: "pkg:pypi/requests@2.20.0", Relationship: "direct", Scope: "runtime", Locator: "requests==2.20.0", Parser: "package-lock.json"},
	})
	seedSnapshotDependencies(t, st, ctx, orgID, projB.ID, now, "package.json", "npm", []DependencyOccurrenceInput{
		{Ecosystem: "npm", Name: "shared", Version: "2.0.0", PURL: "pkg:npm/shared@2.0.0", Relationship: "direct", Scope: "runtime", Locator: "shared@2.0.0", Parser: "package-lock.json"},
	})
	seedSucceededScanEvidence(t, st, ctx, orgID, projA.ID, userID, []ScanFinding{
		{
			VulnerabilityID: "GHSA-group-0001", Severity: "CRITICAL",
			PackagePURL: "pkg:npm/shared@1.0.0", PackageName: "shared", PackageVersion: "1.0.0",
			Ecosystem: "npm", SourcePath: "package-lock.json",
		},
	})

	groups, summary, total, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{Limit: 100})
	if err != nil {
		t.Fatalf("DependencyPackagesFiltered: %v", err)
	}
	if total != 3 || len(groups) != 3 {
		t.Fatalf("total=%d len=%d, want 3 packages", total, len(groups))
	}
	if summary.TotalPackages != 3 || summary.TotalVersions != 4 || summary.VulnerablePackages != 1 || summary.SprawledPackages != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.Ecosystems) != 2 || summary.Ecosystems[0].Ecosystem != "npm" || summary.Ecosystems[0].Packages != 2 || summary.Ecosystems[0].Versions != 3 || summary.Ecosystems[0].Vulnerable != 1 || summary.Ecosystems[0].Sprawled != 1 {
		t.Fatalf("unexpected ecosystems summary: %+v", summary.Ecosystems)
	}

	shared := groups[0]
	if shared.Ecosystem != "npm" || shared.Name != "shared" || shared.VersionCount != 2 || !shared.Sprawled {
		t.Fatalf("expected shared to lead with 2 versions, got %+v", shared)
	}
	if shared.ProjectCount != 2 || shared.Occurrences != 2 || shared.VulnCount != 1 || shared.MaxSeverity != "CRITICAL" {
		t.Fatalf("unexpected shared aggregates: %+v", shared)
	}
	if len(shared.Versions) != 2 || shared.Versions[0].Package.Version != "1.0.0" || shared.Versions[1].Package.Version != "2.0.0" {
		t.Fatalf("unexpected shared versions: %+v", shared.Versions)
	}
	if shared.Versions[0].VulnCount != 1 || shared.Versions[0].MaxSeverity != "CRITICAL" || shared.Versions[1].VulnCount != 0 {
		t.Fatalf("unexpected per-version vulnerability data: %+v", shared.Versions)
	}

	sprawlOnly, _, sprawlTotal, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{SprawlOnly: true, Limit: 100})
	if err != nil || sprawlTotal != 1 || len(sprawlOnly) != 1 || sprawlOnly[0].Name != "shared" || sprawlOnly[0].VersionCount != 2 {
		t.Fatalf("sprawl filter wrong: total=%d groups=%+v err=%v", sprawlTotal, sprawlOnly, err)
	}
	vulnOnly, _, vulnTotal, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{VulnerableOnly: true, Limit: 100})
	if err != nil || vulnTotal != 1 || len(vulnOnly) != 1 || vulnOnly[0].VersionCount != 1 || vulnOnly[0].Versions[0].Package.Version != "1.0.0" {
		t.Fatalf("vulnerable filter wrong: total=%d groups=%+v err=%v", vulnTotal, vulnOnly, err)
	}
	pypi, _, pypiTotal, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{Ecosystem: "pypi", Limit: 100})
	if err != nil || pypiTotal != 1 || len(pypi) != 1 || pypi[0].Name != "requests" {
		t.Fatalf("ecosystem filter wrong: total=%d groups=%+v err=%v", pypiTotal, pypi, err)
	}
	searched, _, searchTotal, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{Query: "SHARED", Limit: 100})
	if err != nil || searchTotal != 1 || len(searched) != 1 || searched[0].VersionCount != 2 {
		t.Fatalf("query filter wrong: total=%d groups=%+v err=%v", searchTotal, searched, err)
	}
	projectB, _, projectTotal, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{ProjectID: &projB.ID, Limit: 100})
	if err != nil || projectTotal != 1 || len(projectB) != 1 || projectB[0].Name != "shared" || projectB[0].VersionCount != 1 || projectB[0].Versions[0].Package.Version != "2.0.0" {
		t.Fatalf("project filter wrong: total=%d groups=%+v err=%v", projectTotal, projectB, err)
	}
	paged, _, pageTotal, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{Limit: 1, Offset: 1})
	if err != nil || pageTotal != 3 || len(paged) != 1 {
		t.Fatalf("pagination wrong: total=%d len=%d err=%v", pageTotal, len(paged), err)
	}
	if _, _, _, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{Sort: "bogus"}); err == nil {
		t.Fatal("unsupported sort must error")
	}
	if _, _, _, err := st.DependencyPackagesFiltered(ctx, orgID, DependencyIndexFilter{Relationship: "bogus"}); err == nil {
		t.Fatal("unsupported relationship must error")
	}
}
