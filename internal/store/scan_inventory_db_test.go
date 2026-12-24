//go:build dbtest

package store

import (
	"testing"
)

func TestDependencyIndexIncludesCIScanWithoutSnapshot(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "ci-only-project", "active")

	if _, err := st.LatestRepositorySnapshot(ctx, orgID, project.ID); err == nil {
		t.Fatal("fixture project must not have a repository snapshot")
	}
	seedSucceededScanEvidence(t, st, ctx, orgID, project.ID, userID, nil)

	entries, total, err := st.DependencyIndex(ctx, orgID, "", "", 100, 0)
	if err != nil {
		t.Fatalf("DependencyIndex: %v", err)
	}
	if total != 1 || len(entries) != 1 {
		t.Fatalf("DependencyIndex total=%d entries=%d, want 1 from CI scan", total, len(entries))
	}
	got := entries[0]
	if got.Package.Name != "example.com/mod" || got.Package.Version != "v1.0.0" {
		t.Fatalf("unexpected package %+v", got.Package)
	}
	if got.ProjectCount != 1 || got.Occurrences != 1 || got.UnknownCount != 1 {
		t.Fatalf("unexpected counts project=%d occurrences=%d unknown=%d", got.ProjectCount, got.Occurrences, got.UnknownCount)
	}

	fb, err := st.ScanInventoryFallback(ctx, orgID, project.ID)
	if err != nil {
		t.Fatalf("ScanInventoryFallback: %v", err)
	}
	if len(fb.Entries) != 1 || fb.Entries[0].Path != "go.mod" || fb.Entries[0].FileKind != "lockfile" {
		t.Fatalf("unexpected fallback entries %+v", fb.Entries)
	}
	if len(fb.Dependencies) != 1 || fb.Dependencies[0].Package.PURL != got.Package.PURL {
		t.Fatalf("unexpected fallback dependencies %+v", fb.Dependencies)
	}
	again, err := st.ScanInventoryFallback(ctx, orgID, project.ID)
	if err != nil {
		t.Fatalf("ScanInventoryFallback repeat: %v", err)
	}
	if again.Entries[0].ID != fb.Entries[0].ID || again.Dependencies[0].ID != fb.Dependencies[0].ID {
		t.Fatal("fallback ids must be deterministic across reads")
	}
}
