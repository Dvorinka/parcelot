//go:build dbtest

package store

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestComparePackageVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "2.0.0", -1},
		{"1.10.0", "1.2.0", 1},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3-beta", "1.2.3", 1},
		{"1.2", "1.2.0", -1},
	}
	for _, tc := range cases {
		if got := ComparePackageVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("ComparePackageVersions(%q,%q)=%d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestSprawlConsolidationCandidatesOlderVersionsAndFiltersDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	projOld := newDBTestProject(t, st, ctx, orgID, "sprawl-old", "active")
	projMid := newDBTestProject(t, st, ctx, orgID, "sprawl-mid", "active")
	projNew := newDBTestProject(t, st, ctx, orgID, "sprawl-new", "active")
	projEq := newDBTestProject(t, st, ctx, orgID, "sprawl-eq", "active")
	projOther := newDBTestProject(t, st, ctx, orgID, "sprawl-other", "active")
	now := time.Now().UTC()

	seedSnapshotDependencies(t, st, ctx, orgID, projOld.ID, now, "package.json", "npm", []DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "lodash", Version: "1.0.0", PURL: "pkg:npm/lodash@1.0.0",
		Relationship: "direct", Scope: "runtime", Locator: "lodash@1.0.0", Parser: "package-lock.json",
	}})
	seedSnapshotDependencies(t, st, ctx, orgID, projMid.ID, now, "web/package.json", "npm", []DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "lodash", Version: "1.2.0", PURL: "pkg:npm/lodash@1.2.0",
		Relationship: "direct", Scope: "runtime", Locator: "lodash@1.2.0", Parser: "package-lock.json",
	}})
	seedSnapshotDependencies(t, st, ctx, orgID, projNew.ID, now, "package.json", "npm", []DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "lodash", Version: "3.0.0", PURL: "pkg:npm/lodash@3.0.0",
		Relationship: "direct", Scope: "runtime", Locator: "lodash@3.0.0", Parser: "package-lock.json",
	}})
	seedSnapshotDependencies(t, st, ctx, orgID, projEq.ID, now, "package.json", "npm", []DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "lodash", Version: "2.0.0", PURL: "pkg:npm/lodash@2.0.0",
		Relationship: "direct", Scope: "runtime", Locator: "lodash@2.0.0", Parser: "package-lock.json",
	}})
	seedSnapshotDependencies(t, st, ctx, orgID, projOther.ID, now, "package.json", "npm", []DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "react", Version: "17.0.0", PURL: "pkg:npm/react@17.0.0",
		Relationship: "direct", Scope: "runtime", Locator: "react@17.0.0", Parser: "package-lock.json",
	}})

	candidates, truncated, err := st.SprawlConsolidationCandidates(ctx, orgID, SprawlConsolidationFilter{
		Ecosystem: "npm", PackageName: "LODASH", TargetVersion: "2.0.0", Limit: 100,
	})
	if err != nil {
		t.Fatalf("SprawlConsolidationCandidates: %v", err)
	}
	if truncated || len(candidates) != 2 {
		t.Fatalf("candidates len=%d truncated=%v, want 2/false: %+v", len(candidates), truncated, candidates)
	}
	byProject := map[uuid.UUID]SprawlConsolidationCandidate{}
	for _, c := range candidates {
		byProject[c.ProjectID] = c
	}
	oldCand, ok := byProject[projOld.ID]
	if !ok || len(oldCand.Versions) != 1 || oldCand.Versions[0] != "1.0.0" ||
		len(oldCand.SourcePaths) != 1 || oldCand.SourcePaths[0] != "package.json" {
		t.Fatalf("old candidate = %+v ok=%v", oldCand, ok)
	}
	midCand, ok := byProject[projMid.ID]
	if !ok || len(midCand.Versions) != 1 || midCand.Versions[0] != "1.2.0" ||
		len(midCand.SourcePaths) != 1 || midCand.SourcePaths[0] != "web/package.json" {
		t.Fatalf("mid candidate = %+v ok=%v", midCand, ok)
	}
	if _, ok := byProject[projNew.ID]; ok {
		t.Fatalf("newer version project should not be included: %+v", byProject[projNew.ID])
	}
	if _, ok := byProject[projEq.ID]; ok {
		t.Fatalf("equal version project should not be included")
	}

	filtered, truncated, err := st.SprawlConsolidationCandidates(ctx, orgID, SprawlConsolidationFilter{
		Ecosystem: "npm", PackageName: "lodash", TargetVersion: "2.0.0",
		ProjectIDs: []uuid.UUID{projMid.ID}, Limit: 100,
	})
	if err != nil || truncated || len(filtered) != 1 || filtered[0].ProjectID != projMid.ID {
		t.Fatalf("project filter = %+v truncated=%v err=%v", filtered, truncated, err)
	}
	limited, truncated, err := st.SprawlConsolidationCandidates(ctx, orgID, SprawlConsolidationFilter{
		Ecosystem: "npm", PackageName: "lodash", TargetVersion: "2.0.0", Limit: 1,
	})
	if err != nil || !truncated || len(limited) != 1 {
		t.Fatalf("limit 1 = %+v truncated=%v err=%v, want 1/true", limited, truncated, err)
	}
	foreignCandidates, _, err := st.SprawlConsolidationCandidates(ctx, uuid.New(), SprawlConsolidationFilter{
		Ecosystem: "npm", PackageName: "lodash", TargetVersion: "2.0.0", Limit: 100,
	})
	if err != nil || len(foreignCandidates) != 0 {
		t.Fatalf("foreign org candidates = %+v err=%v", foreignCandidates, err)
	}
}
