//go:build dbtest

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/ownership"
	"github.com/dvorinka/parcelot/internal/secgraph"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestSecurityGraphSevenHopChainDOTAndACLDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-graph-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	other := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)
	otherCookie := sessionCookieFromLogin(t, srv, other.Email, pw)

	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID:         owner.OrgID,
		Slug:          "graph-" + uuid.NewString()[:8],
		Name:          "payments-api",
		Provider:      "git",
		RepoFullName:  "example/payments-api",
		DefaultBranch: "main",
		Status:        "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	reqID := uuid.New()
	runID := uuid.New()
	shaSum := sha256.Sum256([]byte("graph-seed"))
	sha := hex.EncodeToString(shaSum[:])
	imgDigest := "sha256:" + strings.Repeat("7", 64)

	pool := st.Pool()
	if _, err := pool.Exec(ctx, `INSERT INTO scan_requests (id, org_id, project_id, scan_type, target, engine, isolation, worker_pool, input_digest, idempotency_key, priority, timeout_seconds, status)
		VALUES ($1,$2,$3,'dependency-vulnerabilities','{}'::jsonb,'{}'::jsonb,'{}'::jsonb,'default',$4,$5,100,300,'succeeded')`,
		reqID, owner.OrgID, proj.ID, sha, "graph-"+reqID.String()); err != nil {
		t.Fatal(err)
	}
	workerID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO scan_workers (id, org_id, name, status, token_hash, token_prefix)
		VALUES ($1,$2,$3,'online',$4,'prc_test')`, workerID, owner.OrgID, "graph-worker-"+workerID.String()[:8], sha+workerID.String()[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, input_digest, lease_id, lease_expires_at, work_envelope, status)
		VALUES ($1,$2,$3,$4,$5,1,$6,$7,now()+interval '1 hour','{}'::jsonb,'succeeded')`,
		runID, owner.OrgID, reqID, proj.ID, workerID, sha, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, normalized_sha256, package_count, finding_count, truncated, finished_at, on_default_branch)
		VALUES ($1,$2,$3,$4,'dependency-vulnerabilities','parcelot.scan.normalized.v1',$5,1,1,false,now(),true)`,
		runID, owner.OrgID, proj.ID, reqID, sha); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scan_findings (scan_run_id, org_id, vulnerability_id, severity, package_purl, package_name, package_version, ecosystem, source_path, reachability, reachability_tier)
		VALUES ($1,$2,'CVE-2026-9999','CRITICAL','pkg:golang/example.org/lib@v1.0.0','example.org/lib','v1.0.0','go','go.mod','reachable','runtime')`,
		runID, owner.OrgID); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProjectCodeowners(ctx, owner.OrgID, proj.ID, "CODEOWNERS", sha, []ownership.Rule{{Pattern: "*", Owners: []string{"@payments-team"}}}); err != nil {
		t.Fatal(err)
	}
	regConnID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO registry_connections (id, org_id, name, registry_url, status)
		VALUES ($1,$2,'ghcr','https://ghcr.io','connected')`, regConnID, owner.OrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertRegistryImageDigest(ctx, store.RegistryImageDigest{
		OrgID: owner.OrgID, RegistryConnectionID: regConnID, ProjectID: &proj.ID,
		Repository: "ghcr.io/example/payments-api", Tag: "1.0.0", Digest: imgDigest,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordAttestation(ctx, store.ArtifactAttestation{
		OrgID: owner.OrgID, ProjectID: proj.ID, SubjectType: "image",
		SubjectRef: "ghcr.io/example/payments-api:1.0.0", SubjectDigest: imgDigest,
		AttestationKind: "slsa_provenance", Status: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deployments (org_id, project_id, source_path, workload, environment, image_reference, image_repository, image_tag, image_digest)
		VALUES ($1,$2,'deploy/prod.yaml','payments-prod','production','ghcr.io/example/payments-api:1.0.0','ghcr.io/example/payments-api','1.0.0',$3)`,
		owner.OrgID, proj.ID, imgDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO cluster_workloads (org_id, cluster, namespace, workload, kind, image_reference, repository, tag, digest, environment)
		VALUES ($1,'prod-cluster','prod','deployment/payments-api','Deployment','ghcr.io/example/payments-api:1.0.0','ghcr.io/example/payments-api','1.0.0',$2,'production')`,
		owner.OrgID, imgDigest); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/security-graph?reachable_only=true&production_only=true", nil, nil, cookie)
	t.Logf("security-graph seeded query elapsed=%s", time.Since(start))
	if rec.Code != http.StatusOK {
		t.Fatalf("graph status=%d body=%s", rec.Code, rec.Body.String())
	}
	var g secgraph.Graph
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	if len(g.AttackPaths) != 1 || g.Summary.NodeCount != 7 || g.Summary.EdgeCount != 6 {
		t.Fatalf("expected 7-node 6-edge chain, got paths=%d summary=%+v", len(g.AttackPaths), g.Summary)
	}
	p := g.AttackPaths[0]
	if !p.RuntimeLive || !p.ProductionExposed || p.AttestationStatus != "verified" || p.Owner != "@payments-team" {
		t.Fatalf("unexpected attack path: %+v", p)
	}

	dotRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/security-graph?format=dot", nil, nil, cookie)
	if dotRec.Code != http.StatusOK || !strings.Contains(dotRec.Body.String(), "digraph parcelot_security_graph") {
		t.Fatalf("dot export=%d %s", dotRec.Code, dotRec.Body.String())
	}

	otherRec := doJSONRequest(srv, http.MethodGet, "/api/v1/security-graph", nil, nil, otherCookie)
	if otherRec.Code != http.StatusOK || strings.Contains(otherRec.Body.String(), "CVE-2026-9999") {
		t.Fatalf("cross-tenant leak: %d %s", otherRec.Code, otherRec.Body.String())
	}
}
