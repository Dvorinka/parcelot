//go:build dbtest

package store

import (
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/deployments"
)

func TestDeploymentsLinkRegistryDigestsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	projectID := uuid.New()
	suffix := uuid.NewString()[:8]
	repoName := "app-" + suffix
	if _, err := st.pool.Exec(ctx, `INSERT INTO projects (id, org_id, slug, name, provider, repo_full_name)
		VALUES ($1,$2,$3,$4,'github',$5)`, projectID, orgID, "p-"+suffix, "app", "acme/"+repoName); err != nil {
		t.Fatalf("insert project: %v", err)
	}
	t.Cleanup(func() { _, _ = st.pool.Exec(ctx, `DELETE FROM orgs WHERE id=$1`, orgID) })
	var connID uuid.UUID
	if err := st.pool.QueryRow(ctx, `INSERT INTO registry_connections (org_id, name, registry_url)
		VALUES ($1,$2,'https://ghcr.io') RETURNING id`, orgID, "ghcr-"+suffix).Scan(&connID); err != nil {
		t.Fatalf("insert registry: %v", err)
	}
	const digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := st.UpsertRegistryImageDigest(ctx, RegistryImageDigest{
		OrgID: orgID, RegistryConnectionID: connID, Repository: "acme/" + repoName, Tag: "latest", Digest: digest,
	}); err != nil {
		t.Fatalf("upsert digest: %v", err)
	}
	rows := []deployments.Deployment{
		{SourcePath: "deploy/docker-compose.dev.yml", Workload: "compose/worker", Environment: "development", ImageReference: "ghcr.io/acme/" + repoName + ":latest", ImageRepository: "ghcr.io/acme/" + repoName, ImageTag: "latest"},
		{SourcePath: "deploy/docker-compose.prod.yml", Workload: "compose/web", Environment: "production", ImageReference: "ghcr.io/acme/" + repoName + ":latest", ImageRepository: "ghcr.io/acme/" + repoName, ImageTag: "latest"},
		{SourcePath: "k8s/none.yaml", Workload: "deployment/other", Environment: "unknown", ImageReference: "ghcr.io/acme/other:1.0", ImageRepository: "ghcr.io/acme/other", ImageTag: "1.0"},
	}
	if err := st.ReplaceProjectDeployments(ctx, orgID, projectID, rows); err != nil {
		t.Fatalf("replace deployments: %v", err)
	}
	list, total, err := st.ListDeployments(ctx, orgID, "", &projectID, 50, 0)
	if err != nil || total != 3 || len(list) != 3 {
		t.Fatalf("list deployments = %d %+v, %v", total, list, err)
	}
	if list[0].Environment != "production" || list[0].MatchedDigest != digest {
		t.Fatalf("production deployment first with matched digest = %+v", list[0])
	}
	if list[2].Environment != "unknown" || list[2].MatchedDigest != "" {
		t.Fatalf("unknown deployment = %+v", list[2])
	}
	prod, total, err := st.ListDeployments(ctx, orgID, "production", &projectID, 50, 0)
	if err != nil || total != 1 || len(prod) != 1 || prod[0].Workload != "compose/web" {
		t.Fatalf("production filter = %d %+v, %v", total, prod, err)
	}
	images, _, err := st.ListRegistryImageDigests(ctx, orgID, connID, 50, 0)
	if err != nil || len(images) != 1 || !images[0].Production || len(images[0].Environments) != 2 || len(images[0].Deployments) != 2 {
		t.Fatalf("linked images = %+v, %v", images, err)
	}
	if images[0].Environments[0] != "production" || images[0].Environments[1] != "development" {
		t.Fatalf("environment order = %#v", images[0].Environments)
	}
	// Replacing with no rows clears the project deployments.
	if err := st.ReplaceProjectDeployments(ctx, orgID, projectID, nil); err != nil {
		t.Fatalf("clear deployments: %v", err)
	}
	if _, total, err := st.ListDeployments(ctx, orgID, "", &projectID, 50, 0); err != nil || total != 0 {
		t.Fatalf("deployments after clear total=%d err=%v", total, err)
	}
}
