//go:build dbtest

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func newAPIDBTestServer(t *testing.T, st *store.Store) *Server {
	t.Helper()
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, ManifestMaxBytes: 4 << 20,
		PublicBaseURL: "http://localhost:18080",
		SecretKey:     []byte("01234567890123456789012345678901"),
	}
	return New(cfg, st, cipher, zap.NewNop(), nil)
}

func seedAPIDependencySnapshot(t *testing.T, st *store.Store, ctx context.Context, orgID, projectID uuid.UUID, manifestPath, ecosystem, pkgName, version, purl string) {
	t.Helper()
	sum := sha256.Sum256([]byte(projectID.String() + manifestPath + pkgName + version))
	commit := hex.EncodeToString(sum[:])[:40]
	tree := strings.Repeat("7", 40)
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: orgID, ProjectID: projectID, Provider: "github", DefaultBranch: "main",
		CommitSHA: commit, TreeSHA: tree,
	}, []store.RepositoryFileEntry{{
		Path: manifestPath, EntryType: "blob", Mode: "100644",
		BlobSHA: strings.Repeat("3", 40), Ecosystem: ecosystem, FileKind: "manifest",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	entries, err := st.RepositoryDependencyEntries(ctx, orgID, snap.ID)
	if err != nil || len(entries) != 1 {
		t.Fatalf("RepositoryDependencyEntries count=%d err=%v", len(entries), err)
	}
	ing, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: orgID, SnapshotID: snap.ID, FileEntryID: entries[0].ID, Status: "fetched", MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}
	if err := st.ReplaceDependencyOccurrences(ctx, ing, []store.DependencyOccurrenceInput{{
		Ecosystem: ecosystem, Name: pkgName, Version: version, PURL: purl,
		Relationship: "direct", Scope: "runtime", Locator: pkgName + "@" + version, Parser: "package-lock.json",
	}}); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences: %v", err)
	}
}

func TestBoardPlanAPIValidationPersistAndIsolationDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	otherOwner := seedAuthOrgUser(t, st, ctx, password)
	srv := newAPIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "board-" + uuid.NewString()[:8], Name: "board-app",
		Provider: "github", RepoFullName: "acme/board-app", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("upsert project: %v", err)
	}
	foreignProject, err := st.UpsertProject(ctx, store.Project{
		OrgID: otherOwner.OrgID, Slug: "board-foreign-" + uuid.NewString()[:8], Name: "foreign",
		Provider: "github", RepoFullName: "acme/foreign", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("upsert foreign project: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM update_runs WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, owner.OrgID)
	})

	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/board/plan", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial GET /board/plan = %d: %s", rec.Code, rec.Body.String())
	}
	var planResp struct {
		Items []store.BoardPlanItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &planResp); err != nil || planResp.Items == nil || len(planResp.Items) != 0 {
		t.Fatalf("initial plan items=%+v err=%v body=%s", planResp.Items, err, rec.Body.String())
	}
	item := map[string]any{
		"key": "npm:lodash:board", "project_id": project.ID, "package_name": "lodash",
		"package_version": "4.17.20", "ecosystem": "NPM", "source_path": "package-lock.json",
		"suggested_version": "4.17.21", "vulnerability_ids": []string{"CVE-2021-23337"},
		"target_route": "update",
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{item}}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /board/plan = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &planResp); err != nil || len(planResp.Items) != 1 ||
		planResp.Items[0].Key != "npm:lodash:board" || planResp.Items[0].Ecosystem != "npm" ||
		planResp.Items[0].TargetRoute != "update" || planResp.Items[0].ProjectID != project.ID {
		t.Fatalf("PUT plan response=%+v err=%v body=%s", planResp.Items, err, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/board/plan", nil, nil, cookie)
	if err := json.Unmarshal(rec.Body.Bytes(), &planResp); err != nil || len(planResp.Items) != 1 || planResp.Items[0].Key != "npm:lodash:board" {
		t.Fatalf("GET persisted plan=%+v err=%v body=%s", planResp.Items, err, rec.Body.String())
	}

	// Validation failures must not change the stored plan.
	dup := map[string]any{
		"key": "dup", "project_id": project.ID, "package_name": "a", "package_version": "1",
		"ecosystem": "npm", "source_path": "package.json", "suggested_version": "2",
		"vulnerability_ids": []string{"CVE-1"},
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{dup, dup}}, nil, cookie)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_plan" {
		t.Fatalf("duplicate key PUT = %d %s", rec.Code, rec.Body.String())
	}
	missing := map[string]any{
		"key": "missing", "project_id": project.ID, "package_name": "",
		"package_version": "1", "ecosystem": "npm", "source_path": "package.json",
		"suggested_version": "2", "vulnerability_ids": []string{"CVE-1"},
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{missing}}, nil, cookie)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_plan" {
		t.Fatalf("missing field PUT = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{map[string]any{
		"key": "x", "project_id": "not-a-uuid", "package_name": "a", "package_version": "1",
		"ecosystem": "npm", "source_path": "package.json", "suggested_version": "2",
		"vulnerability_ids": []string{"CVE-1"},
	}}}, nil, cookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid project uuid PUT = %d %s", rec.Code, rec.Body.String())
	}
	unknownProject := map[string]any{
		"key": "unknown", "project_id": uuid.New(), "package_name": "a", "package_version": "1",
		"ecosystem": "npm", "source_path": "package.json", "suggested_version": "2",
		"vulnerability_ids": []string{"CVE-1"},
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{unknownProject}}, nil, cookie)
	if rec.Code != http.StatusNotFound || apiErrorCode(t, rec) != "not_found" {
		t.Fatalf("unknown project PUT = %d %s", rec.Code, rec.Body.String())
	}
	crossOrg := map[string]any{
		"key": "foreign", "project_id": foreignProject.ID, "package_name": "a", "package_version": "1",
		"ecosystem": "npm", "source_path": "package.json", "suggested_version": "2",
		"vulnerability_ids": []string{"CVE-1"},
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{crossOrg}}, nil, cookie)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-org project PUT = %d %s", rec.Code, rec.Body.String())
	}
	tooMany := make([]any, 51)
	for i := range tooMany {
		tooMany[i] = map[string]any{
			"key": "k-" + uuid.NewString(), "project_id": project.ID, "package_name": "a",
			"package_version": "1", "ecosystem": "npm", "source_path": "package.json",
			"suggested_version": "2", "vulnerability_ids": []string{"CVE-1"},
		}
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": tooMany}, nil, cookie)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_plan" {
		t.Fatalf("51 items PUT = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{}, nil, cookie)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_items" {
		t.Fatalf("missing items PUT = %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/board/plan", nil, nil, cookie)
	if err := json.Unmarshal(rec.Body.Bytes(), &planResp); err != nil || len(planResp.Items) != 1 || planResp.Items[0].Key != "npm:lodash:board" {
		t.Fatalf("plan changed after invalid PUTs: %+v body=%s", planResp.Items, rec.Body.String())
	}

	// Another org's user is isolated.
	otherSRV := newAPIDBTestServer(t, st)
	otherCookie := sessionCookieFromLogin(t, otherSRV, otherOwner.Email, password)
	rec = doJSONRequest(otherSRV, http.MethodGet, "/api/v1/board/plan", nil, nil, otherCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("other org GET /board/plan = %d: %s", rec.Code, rec.Body.String())
	}
	var otherPlan struct {
		Items []store.BoardPlanItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &otherPlan); err != nil || len(otherPlan.Items) != 0 {
		t.Fatalf("other org plan = %+v err=%v", otherPlan.Items, err)
	}

	// API token scope: read token can read but not write.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "board-read", "scopes": []string{"read"},
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint read token = %d: %s", rec.Code, rec.Body.String())
	}
	var tokenResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenResp); err != nil {
		t.Fatal(err)
	}
	readHeaders := map[string]string{"Authorization": "Bearer " + tokenResp.Token}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/board/plan", nil, readHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("read token GET plan = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{item}}, readHeaders)
	if rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "insufficient_scope" {
		t.Fatalf("read token PUT plan = %d %s", rec.Code, rec.Body.String())
	}

	// Empty replacement and idempotent clear.
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/board/plan", map[string]any{"items": []any{}}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty PUT plan = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodDelete, "/api/v1/board/plan", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE plan = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/board/plan", nil, nil, cookie)
	if err := json.Unmarshal(rec.Body.Bytes(), &planResp); err != nil || len(planResp.Items) != 0 {
		t.Fatalf("plan after DELETE = %+v err=%v", planResp.Items, err)
	}
}

func TestPortfolioConsolidateAPIDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newAPIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM update_runs WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, owner.OrgID)
	})

	newProject := func(prefix string) store.Project {
		p, err := st.UpsertProject(ctx, store.Project{
			OrgID: owner.OrgID, Slug: prefix + "-" + uuid.NewString()[:8], Name: prefix,
			Provider: "github", RepoFullName: "acme/" + prefix, DefaultBranch: "main", Status: "active",
		})
		if err != nil {
			t.Fatalf("upsert project: %v", err)
		}
		return p
	}
	projOld := newProject("sprawl-old")
	projMid := newProject("sprawl-mid")
	projNew := newProject("sprawl-new")
	seedAPIDependencySnapshot(t, st, ctx, owner.OrgID, projOld.ID, "package.json", "npm", "lodash", "1.0.0", "pkg:npm/lodash@1.0.0")
	seedAPIDependencySnapshot(t, st, ctx, owner.OrgID, projMid.ID, "package.json", "npm", "lodash", "1.2.0", "pkg:npm/lodash@1.2.0")
	seedAPIDependencySnapshot(t, st, ctx, owner.OrgID, projNew.ID, "package.json", "npm", "lodash", "3.0.0", "pkg:npm/lodash@3.0.0")

	// Invalid inputs are rejected before any update work is queued.
	for _, body := range []map[string]any{
		{"package_name": "lodash", "ecosystem": "bogus", "target_version": "2.0.0"},
		{"package_name": "", "ecosystem": "npm", "target_version": "2.0.0"},
		{"package_name": "lodash", "ecosystem": "npm", "target_version": ""},
		{"package_name": "lodash", "ecosystem": "npm", "target_version": "2.0.0", "project_ids": []string{"bad"}},
		{"package_name": "lodash", "ecosystem": "npm", "target_version": "2.0.0", "project_ids": func() []string {
			ids := make([]string, 101)
			for i := range ids {
				ids[i] = uuid.NewString()
			}
			return ids
		}()},
	} {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/consolidate", body, nil, cookie)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid consolidate body %v = %d %s", body, rec.Code, rec.Body.String())
		}
	}

	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/consolidate", map[string]any{
		"package_name": "lodash", "ecosystem": "NPM", "target_version": "2.0.0",
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST consolidate = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		PackageName   string `json:"package_name"`
		Ecosystem     string `json:"ecosystem"`
		TargetVersion string `json:"target_version"`
		Results       []struct {
			ProjectID       uuid.UUID  `json:"project_id"`
			RepoFullName    string     `json:"repo_full_name"`
			Status          string     `json:"status"`
			Reason          string     `json:"reason"`
			FromVersions    []string   `json:"from_versions"`
			SourcePaths     []string   `json:"source_paths"`
			UpdateRequestID *uuid.UUID `json:"update_request_id"`
			TargetPaths     []string   `json:"target_paths"`
		} `json:"results"`
		Totals struct {
			Matched int `json:"matched"`
			Queued  int `json:"queued"`
			Skipped int `json:"skipped"`
		} `json:"totals"`
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode consolidate response: %v body=%s", err, rec.Body.String())
	}
	if resp.PackageName != "lodash" || resp.Ecosystem != "npm" || resp.TargetVersion != "2.0.0" ||
		resp.Truncated || resp.Totals.Matched != 2 || resp.Totals.Queued != 2 || resp.Totals.Skipped != 0 ||
		len(resp.Results) != 2 {
		t.Fatalf("consolidate response = %+v", resp)
	}
	for _, result := range resp.Results {
		if result.Status != "queued" || result.UpdateRequestID == nil || result.Reason == "" ||
			len(result.FromVersions) != 1 || len(result.SourcePaths) != 1 || result.SourcePaths[0] != "package.json" {
			t.Fatalf("queued result = %+v", result)
		}
		if result.ProjectID == projNew.ID {
			t.Fatalf("newer project was queued: %+v", result)
		}
		req, err := st.UpdateRequestByID(ctx, owner.OrgID, *result.UpdateRequestID)
		if err != nil {
			t.Fatalf("UpdateRequestByID: %v", err)
		}
		if req.EngineName != "lockfile-regen" || req.ProjectID != result.ProjectID || req.Status != "queued" ||
			len(req.TargetPatches) != 1 || req.TargetPatches[0].PackageName != "lodash" ||
			req.TargetPatches[0].TargetVersion != "2.0.0" || req.TargetPatches[0].Ecosystem != "npm" {
			t.Fatalf("queued update request = %+v", req)
		}
	}

	// Repeating the sweep reports in-flight skips honestly and queues nothing new.
	resp.Results = nil
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/consolidate", map[string]any{
		"package_name": "lodash", "ecosystem": "npm", "target_version": "2.0.0",
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat consolidate = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Totals.Matched != 2 || resp.Totals.Queued != 0 || resp.Totals.Skipped != 2 {
		t.Fatalf("repeat totals = %+v", resp.Totals)
	}
	for _, result := range resp.Results {
		if result.Status != "skipped" || result.Reason == "" || result.UpdateRequestID != nil {
			t.Fatalf("repeat result = %+v", result)
		}
	}

	// A non-admin member without a maintain grant is skipped per repository.
	memberPassword := "parcelot-dbtest-pass-5678"
	memberHash, err := auth.HashPassword(memberPassword)
	if err != nil {
		t.Fatal(err)
	}
	memberEmail := "member-" + uuid.NewString()[:8] + "@example.invalid"
	member, err := st.CreateOrgMember(ctx, owner.OrgID, memberEmail, "member", memberHash, "member")
	if err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM users WHERE id=$1`, member.UserID)
	})
	memberCookie := sessionCookieFromLogin(t, srv, memberEmail, memberPassword)
	resp.Results = nil
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/consolidate", map[string]any{
		"package_name": "lodash", "ecosystem": "npm", "target_version": "2.0.0",
		"project_ids": []string{projOld.ID.String()},
	}, nil, memberCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("member consolidate = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Totals.Matched != 1 || resp.Totals.Queued != 0 || resp.Totals.Skipped != 1 ||
		len(resp.Results) != 1 || resp.Results[0].Status != "skipped" || !strings.Contains(resp.Results[0].Reason, "maintain") {
		t.Fatalf("member consolidate = %+v", resp)
	}

	// Project filter with no older versions matches nothing.
	resp.Results = nil
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/consolidate", map[string]any{
		"package_name": "lodash", "ecosystem": "npm", "target_version": "2.0.0",
		"project_ids": []string{projNew.ID.String()},
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("newer project filter = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Totals.Matched != 0 || len(resp.Results) != 0 {
		t.Fatalf("newer project filter response = %+v", resp)
	}
}

func TestClusterWorkloadsMultiNamespaceAPIDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newAPIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM cluster_workloads WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, owner.OrgID)
	})
	baseItem := func(namespace, node string) map[string]any {
		return map[string]any{
			"namespace": namespace, "workload": "web", "kind": "Deployment",
			"image_reference": "ghcr.io/acme/app:1.2.3", "environment": "production", "node": node,
		}
	}
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/deployments/cluster-sync", map[string]any{
		"cluster": "prod-eu", "source": "agent", "prune": false,
		"workloads": []any{baseItem("prod", "node-1"), baseItem("staging", "node-2")},
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("multi-namespace cluster-sync = %d: %s", rec.Code, rec.Body.String())
	}
	var syncResp struct {
		SyncedCount int                     `json:"synced_count"`
		PrunedCount int                     `json:"pruned_count"`
		Workloads   []store.ClusterWorkload `json:"workloads"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &syncResp); err != nil {
		t.Fatalf("decode multi-namespace sync: %v body=%s", err, rec.Body.String())
	}
	if syncResp.SyncedCount != 2 || syncResp.PrunedCount != 0 || len(syncResp.Workloads) != 2 ||
		syncResp.Workloads[0].Namespace == syncResp.Workloads[1].Namespace ||
		syncResp.Workloads[0].ID == syncResp.Workloads[1].ID {
		t.Fatalf("multi-namespace cluster-sync response = %+v", syncResp)
	}
	prodID, stagingID := syncResp.Workloads[0].ID, syncResp.Workloads[1].ID
	// A duplicate inside one namespace is still rejected.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/deployments/cluster-sync", map[string]any{
		"cluster": "prod-eu", "source": "agent", "prune": false,
		"workloads": []any{baseItem("prod", "node-1"), baseItem("prod", "node-1")},
	}, nil, cookie)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "duplicate_workload") {
		t.Fatalf("same-namespace duplicate cluster-sync = %d: %s", rec.Code, rec.Body.String())
	}
	// Sequential prune=false update in staging must preserve the prod row.
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/deployments/cluster-sync", map[string]any{
		"cluster": "prod-eu", "source": "agent", "prune": false,
		"workloads": []any{baseItem("staging", "node-9")},
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("sequential staging cluster-sync = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &syncResp); err != nil {
		t.Fatalf("decode sequential sync: %v body=%s", err, rec.Body.String())
	}
	if syncResp.SyncedCount != 1 || len(syncResp.Workloads) != 1 || syncResp.Workloads[0].ID != stagingID || syncResp.Workloads[0].Node != "node-9" {
		t.Fatalf("sequential staging sync = %+v", syncResp)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/deployments/cluster-workloads?cluster=prod-eu", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET cluster-workloads = %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Workloads []store.ClusterWorkloadRow `json:"workloads"`
		Page      struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode cluster-workloads: %v body=%s", err, rec.Body.String())
	}
	if listResp.Page.Total != 2 || len(listResp.Workloads) != 2 {
		t.Fatalf("cluster-workloads after multi-namespace sync = %+v", listResp)
	}
	byNamespace := map[string]store.ClusterWorkloadRow{}
	for _, row := range listResp.Workloads {
		byNamespace[row.Namespace] = row
	}
	if byNamespace["prod"].ID != prodID || byNamespace["prod"].Node != "node-1" {
		t.Fatalf("prod row changed by staging sync: %+v", byNamespace["prod"])
	}
	if byNamespace["staging"].ID != stagingID || byNamespace["staging"].Node != "node-9" {
		t.Fatalf("staging row after sequential sync = %+v", byNamespace["staging"])
	}
}

func TestClusterWorkloadsAPISyncCorrelationAndRuntimeKEVDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newAPIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM cluster_workloads WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM registry_image_digests WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, owner.OrgID)
	})

	suffix := uuid.NewString()[:8]
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "cluster-" + suffix, Name: "cluster-app",
		Provider: "github", RepoFullName: "acme/cluster-" + suffix, DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("upsert project: %v", err)
	}
	const digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	conn, err := st.CreateRegistryConnection(ctx, store.RegistryConnection{
		OrgID: owner.OrgID, Name: "ghcr-" + suffix, RegistryURL: "https://ghcr.io", Status: "connected",
	})
	if err != nil {
		t.Fatalf("CreateRegistryConnection: %v", err)
	}
	digestRow, err := st.UpsertRegistryImageDigest(ctx, store.RegistryImageDigest{
		OrgID: owner.OrgID, RegistryConnectionID: conn.ID, ProjectID: &project.ID,
		Repository: "acme/app", Tag: "1.2.3", Digest: digest,
	})
	if err != nil {
		t.Fatalf("UpsertRegistryImageDigest: %v", err)
	}
	sum := sha256.Sum256([]byte("cluster-api-" + digest))
	inputDigest := hex.EncodeToString(sum[:])
	finished := time.Now().UTC().Add(-5 * time.Minute)
	scanRunID := uuid.New()
	scanReq, _, err := st.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID: owner.OrgID, ProjectID: project.ID, RequestedBy: owner.ID,
		ScanRequestID: uuid.New(), ScanRunID: scanRunID,
		ScanType: string(scancontract.ScanContainerVulnerabilities),
		Target: scancontract.ScanTarget{
			Kind: scancontract.TargetContainerImage, Reference: digest, ImageName: "ghcr.io/acme/app",
		},
		Engine: scancontract.EngineSpec{Name: "grype", Version: "0.87.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "controlled-egress", CredentialMode: "none",
			ReadOnlyRootFilesystem: true, NoNewPrivileges: true, MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20,
			MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest: inputDigest, IdempotencyKey: "cluster-api-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + owner.OrgID.String() + "/scan-runs/" + uuid.NewString() + "/normalized/ci.json",
			SHA256: inputDigest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: store.ScanEvidenceInput{
			ScanType: string(scancontract.ScanContainerVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: inputDigest,
			Findings: []store.ScanFinding{
				{VulnerabilityID: "CVE-2026-1111", Summary: "KEV container library", Severity: "HIGH",
					PackagePURL: "pkg:deb/debian/openssl@3.0.1", PackageName: "openssl", PackageVersion: "3.0.1",
					Ecosystem: "docker", SourcePath: "/usr/lib/libssl.so", SeveritySource: "nvd"},
				{VulnerabilityID: "CVE-2026-2222", Summary: "non-KEV advisory", Severity: "LOW",
					PackagePURL: "pkg:deb/debian/zlib@1.2.11", PackageName: "zlib", PackageVersion: "1.2.11",
					Ecosystem: "docker", SourcePath: "/usr/lib/libz.so", SeveritySource: "nvd"},
			},
		},
		FinishedAt: finished,
	})
	if err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}
	if err := st.SetRegistryImageDigestScan(ctx, owner.OrgID, digestRow.ID, &project.ID, scanReq.ID); err != nil {
		t.Fatalf("SetRegistryImageDigestScan: %v", err)
	}
	var findingID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `SELECT id FROM scan_findings WHERE org_id=$1 AND scan_run_id=$2 AND vulnerability_id='CVE-2026-1111'`,
		owner.OrgID, scanRunID).Scan(&findingID); err != nil {
		t.Fatalf("find scan finding: %v", err)
	}
	var sourceID, itemID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `INSERT INTO intelligence_sources
		(org_id, key, name, upstream_url, license, attribution, redistribution_class, transformer, normalization_version)
		VALUES ($1,'kev-'||$2,'CISA KEV','https://example.invalid/kev','public','CISA','green','kev',1) RETURNING id`,
		owner.OrgID, suffix).Scan(&sourceID); err != nil {
		t.Fatalf("insert intelligence source: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `INSERT INTO intelligence_items
		(org_id, source_id, external_id, kev_exploited, epss_score, raw, raw_sha256)
		VALUES ($1,$2,'CVE-2026-1111',true,0.91,'{}'::jsonb,$3) RETURNING id`,
		owner.OrgID, sourceID, strings.Repeat("b", 64)).Scan(&itemID); err != nil {
		t.Fatalf("insert intelligence item: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO intelligence_matches
		(org_id, project_id, scan_finding_id, intelligence_item_id, match_type, confidence)
		VALUES ($1,$2,$3,$4,'direct_id','exact_scan_vulnerability_id')`,
		owner.OrgID, project.ID, findingID, itemID); err != nil {
		t.Fatalf("insert intelligence match: %v", err)
	}

	// Invalid payloads return 400 and leave no partial writes.
	validItem := map[string]any{
		"namespace": "default", "workload": "web", "kind": "Deployment",
		"image_reference": "ghcr.io/acme/app:1.2.3", "environment": "production", "node": "node-1",
	}
	badPayloads := []map[string]any{
		{"cluster": "", "workloads": []any{validItem}},
		{"cluster": "prod-eu", "workloads": []any{validItem, map[string]any{"workload": "bad", "image_reference": "ghcr.io/acme/app@sha256:bad"}}},
		{"cluster": "prod-eu", "workloads": []any{map[string]any{"workload": "bad", "image_reference": "ghcr.io/acme/app:1", "environment": "qa"}}},
		{"cluster": "prod-eu", "workloads": []any{validItem, validItem}},
		{"cluster": "prod-eu", "workloads": func() []any {
			items := make([]any, 501)
			for i := range items {
				items[i] = map[string]any{"workload": "w-" + uuid.NewString(), "image_reference": "ghcr.io/acme/app:1"}
			}
			return items
		}()},
	}
	for i, bad := range badPayloads {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/deployments/cluster-sync", bad, nil, cookie)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid cluster sync %d = %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	var count int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM cluster_workloads WHERE org_id=$1`, owner.OrgID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial writes after invalid payloads count=%d err=%v", count, err)
	}

	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/deployments/cluster-sync", map[string]any{
		"cluster": "prod-eu", "source": "agent",
		"workloads": []any{validItem},
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST cluster-sync = %d: %s", rec.Code, rec.Body.String())
	}
	var syncResp struct {
		Cluster     string                  `json:"cluster"`
		SyncedCount int                     `json:"synced_count"`
		PrunedCount int                     `json:"pruned_count"`
		Workloads   []store.ClusterWorkload `json:"workloads"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &syncResp); err != nil {
		t.Fatalf("decode cluster sync: %v body=%s", err, rec.Body.String())
	}
	if syncResp.Cluster != "prod-eu" || syncResp.SyncedCount != 1 || syncResp.PrunedCount != 0 ||
		len(syncResp.Workloads) != 1 || syncResp.Workloads[0].Repository != "ghcr.io/acme/app" ||
		syncResp.Workloads[0].Tag != "1.2.3" || syncResp.Workloads[0].Environment != "production" {
		t.Fatalf("cluster sync response = %+v", syncResp)
	}

	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/deployments/cluster-workloads?cluster=prod-eu&environment=production", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET cluster-workloads = %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Workloads []store.ClusterWorkloadRow `json:"workloads"`
		Page      struct {
			Limit  int `json:"limit"`
			Offset int `json:"offset"`
			Total  int `json:"total"`
		} `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode cluster-workloads: %v body=%s", err, rec.Body.String())
	}
	if listResp.Page.Total != 1 || len(listResp.Workloads) != 1 {
		t.Fatalf("cluster-workloads response = %+v", listResp)
	}
	row := listResp.Workloads[0]
	if row.MatchedDigest != digest || row.MatchedTag != "1.2.3" || row.ProjectID == nil || *row.ProjectID != project.ID ||
		row.ProjectName != project.RepoFullName || row.FindingCount != 2 || row.KEVFindingCount != 1 ||
		!row.KEVExploited || row.MaxSeverity != "HIGH" {
		t.Fatalf("enriched cluster workload = %+v", row)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/deployments/cluster-workloads?environment=bogus", nil, nil, cookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid environment GET = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/deployments/cluster-workloads?cluster=nope", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":0`) {
		t.Fatalf("filtered cluster-workloads = %d: %s", rec.Code, rec.Body.String())
	}

	// Board bootstrap includes bounded runtime KEV correlation and remains private.
	boot := doJSONRequest(srv, http.MethodGet, "/api/v1/board/bootstrap", nil, nil, cookie)
	if boot.Code != http.StatusOK {
		t.Fatalf("GET board/bootstrap = %d: %s", boot.Code, boot.Body.String())
	}
	if cache := boot.Header().Get("Cache-Control"); cache != "private, no-cache" {
		t.Fatalf("bootstrap Cache-Control = %q", cache)
	}
	if boot.Header().Get("ETag") == "" {
		t.Fatal("bootstrap response is missing ETag")
	}
	var bootPayload map[string]json.RawMessage
	if err := json.Unmarshal(boot.Body.Bytes(), &bootPayload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"overview", "scans", "portfolio", "trends", "fleet", "connections", "intelligence", "packages", "runtime_kev"} {
		if _, ok := bootPayload[key]; !ok {
			t.Fatalf("bootstrap missing key %q", key)
		}
	}
	var runtimeKEV store.RuntimeKEVReport
	if err := json.Unmarshal(bootPayload["runtime_kev"], &runtimeKEV); err != nil {
		t.Fatalf("decode runtime_kev: %v", err)
	}
	if runtimeKEV.Summary.Workloads != 1 || runtimeKEV.Summary.MatchedDigests != 1 || runtimeKEV.Summary.KEVFindings != 1 ||
		len(runtimeKEV.Findings) != 1 || runtimeKEV.Findings[0].VulnerabilityID != "CVE-2026-1111" ||
		runtimeKEV.Findings[0].Workload != "web" || runtimeKEV.Findings[0].MatchedDigest != digest ||
		!runtimeKEV.Findings[0].KEVExploited {
		t.Fatalf("runtime_kev = %+v", runtimeKEV)
	}

	// Another org cannot see these workloads and sees an empty runtime KEV section.
	otherOwner := seedAuthOrgUser(t, st, ctx, password)
	otherSRV := newAPIDBTestServer(t, st)
	otherCookie := sessionCookieFromLogin(t, otherSRV, otherOwner.Email, password)
	rec = doJSONRequest(otherSRV, http.MethodGet, "/api/v1/deployments/cluster-workloads", nil, nil, otherCookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":0`) {
		t.Fatalf("other org cluster-workloads = %d: %s", rec.Code, rec.Body.String())
	}
	otherBoot := doJSONRequest(otherSRV, http.MethodGet, "/api/v1/board/bootstrap", nil, nil, otherCookie)
	if otherBoot.Code != http.StatusOK {
		t.Fatalf("other bootstrap = %d: %s", otherBoot.Code, otherBoot.Body.String())
	}
	var otherMap map[string]json.RawMessage
	if err := json.Unmarshal(otherBoot.Body.Bytes(), &otherMap); err != nil {
		t.Fatal(err)
	}
	var otherKEV store.RuntimeKEVReport
	if err := json.Unmarshal(otherMap["runtime_kev"], &otherKEV); err != nil {
		t.Fatal(err)
	}
	if otherKEV.Summary.Workloads != 0 || otherKEV.Summary.MatchedDigests != 0 || otherKEV.Summary.KEVFindings != 0 || len(otherKEV.Findings) != 0 {
		t.Fatalf("other org runtime_kev = %+v", otherKEV)
	}
}
