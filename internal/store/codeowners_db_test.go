//go:build dbtest

package store

import (
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/ownership"
)

func TestProjectCodeownersAndOwnerResolverDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	projectID := uuid.New()
	suffix := uuid.NewString()[:8]
	if _, err := st.pool.Exec(ctx, `INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name)
		VALUES ($1,$2,$3,$4,'github',$5)`, projectID, orgID, "p-"+suffix, "app", "acme/app-"+suffix); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	t.Cleanup(func() { _, _ = st.pool.Exec(ctx, `DELETE FROM orgs WHERE id=$1`, orgID) })

	rules := ownership.Parse("*.lock @deps-team\napps/web/ @web-team\n")
	if err := st.UpsertProjectCodeowners(ctx, orgID, projectID, ".github/CODEOWNERS", "abc123", rules); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	rec, err := st.ProjectCodeowners(ctx, orgID, projectID)
	if err != nil || rec.SourcePath != ".github/CODEOWNERS" || rec.CommitSHA != "abc123" || len(rec.Rules) != 2 {
		t.Fatalf("project codeowners = %+v, %v", rec, err)
	}
	all, err := st.AllProjectCodeowners(ctx, orgID)
	if err != nil || len(all) != 1 || all[projectID].Rules[0].Pattern != "*.lock" {
		t.Fatalf("all codeowners = %+v, %v", all, err)
	}
	resolver, err := st.NewOwnerResolver(ctx, orgID)
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	if got := resolver.Owner(projectID, "apps/web/package-lock.json"); got != "@web-team" {
		t.Fatalf("web owner = %q", got)
	}
	if got := resolver.Owner(projectID, "Cargo.lock"); got != "@deps-team" {
		t.Fatalf("deps owner = %q", got)
	}
	if got := resolver.Owner(projectID, "go.mod"); got != "acme" {
		t.Fatalf("fallback owner = %q, want acme", got)
	}
	// Missing project record returns empty rules, not an error.
	empty, err := st.ProjectCodeowners(ctx, orgID, uuid.New())
	if err != nil || len(empty.Rules) != 0 {
		t.Fatalf("missing codeowners = %+v, %v", empty, err)
	}
}
