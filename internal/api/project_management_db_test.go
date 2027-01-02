//go:build dbtest

package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/auth"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestProjectManagementLifecycleExclusionsAndSyncDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-projmgmt-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	otherOwner := seedAuthOrgUser(t, st, ctx, pw)

	memberEmail := "pm-member-" + uuid.NewString()[:8] + "@example.invalid"
	memberHash, err := auth.HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	member, err := st.CreateOrgMember(ctx, owner.OrgID, memberEmail, "PM Member", memberHash, "member")
	if err != nil {
		t.Fatalf("CreateOrgMember: %v", err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}

	var ghMu sync.Mutex
	ghRepos := []map[string]any{}
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/991001/access_tokens":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_projmgmt_tok",
				"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/installation/repositories":
			ghMu.Lock()
			list := append([]map[string]any(nil), ghRepos...)
			ghMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count":  len(list),
				"repositories": list,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghMock.Close()

	artDir := t.TempDir()
	artStore, err := artifacts.Open(artDir)
	if err != nil {
		t.Fatalf("artifacts.Open: %v", err)
	}

	srv := New(&config.Config{
		Env:           "development",
		SecretKey:     secretKey,
		SessionTTL:    time.Hour,
		PublicBaseURL: "http://localhost:18080",
		GitHubAPIURL:  ghMock.URL,
	}, st, cipher, zap.NewNop(), artStore)

	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, pw)
	otherCookie := sessionCookieFromLogin(t, srv, otherOwner.Email, pw)
	memberCookie := sessionCookieFromLogin(t, srv, member.Email, pw)

	pemCT, pemN, _ := cipher.Encrypt(pemText)
	secCT, secN, _ := cipher.Encrypt("webhook-secret-pm")
	ghApp, err := st.PutGitHubApp(ctx, store.GitHubApp{
		OrgID: owner.OrgID, AppID: 7199001, Slug: "parcelot-pm-test", Name: "Parcelot PM Test",
		PEMCiphertext: pemCT, PEMNonce: pemN, SecretCiphertext: secCT, SecretNonce: secN, CreatedBy: owner.ID,
	})
	if err != nil {
		t.Fatalf("PutGitHubApp: %v", err)
	}
	conn, err := st.UpsertInstallationConnection(ctx, owner.OrgID, ghApp.ID, 991001, "acme", "Organization", "all", []byte(`{}`))
	if err != nil {
		t.Fatalf("UpsertInstallationConnection: %v", err)
	}

	// Seed two active repos via connection sync.
	ghMu.Lock()
	ghRepos = []map[string]any{
		{"id": 1001, "name": "alpha", "full_name": "acme/alpha", "html_url": "https://github.com/acme/alpha", "default_branch": "main", "private": false, "archived": false},
		{"id": 1002, "name": "beta", "full_name": "acme/beta", "html_url": "https://github.com/acme/beta", "default_branch": "main", "private": false, "archived": false},
	}
	ghMu.Unlock()
	if err := srv.performConnectionSync(ctx, owner.OrgID, conn.ID, nil); err != nil {
		t.Fatalf("initial performConnectionSync: %v", err)
	}
	alpha, err := st.ProjectByRepo(ctx, owner.OrgID, "github", "acme/alpha")
	if err != nil {
		t.Fatalf("ProjectByRepo alpha: %v", err)
	}
	beta, err := st.ProjectByRepo(ctx, owner.OrgID, "github", "acme/beta")
	if err != nil {
		t.Fatalf("ProjectByRepo beta: %v", err)
	}

	// Seed a snapshot + finding on alpha so portfolio queries have real evidence.
	sha := strings.Repeat("a", 40)
	tree := strings.Repeat("b", 40)
	sz := int64(120)
	snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
		OrgID: owner.OrgID, ProjectID: alpha.ID, Provider: "github", DefaultBranch: "main",
		CommitSHA: sha, TreeSHA: tree, ManifestCount: 1, LockfileCount: 1, EntryCount: 1,
	}, []store.RepositoryFileEntry{{
		Path: "package-lock.json", EntryType: "blob", Mode: "100644", SizeBytes: &sz,
		BlobSHA: strings.Repeat("c", 40), Ecosystem: "npm", FileKind: "lockfile",
	}})
	if err != nil {
		t.Fatalf("PutRepositorySnapshot: %v", err)
	}
	storedEntries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
	if err != nil || len(storedEntries) == 0 {
		t.Fatalf("RepositoryDependencyEntries: len=%d err=%v", len(storedEntries), err)
	}
	ingestion, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
		OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: storedEntries[0].ID,
		Status: "fetched", MaxBytes: 1024 * 1024,
	})
	if err != nil {
		t.Fatalf("PutManifestFileIngestion: %v", err)
	}
	if err := st.ReplaceDependencyOccurrences(ctx, ingestion, []store.DependencyOccurrenceInput{{
		Ecosystem: "npm", Name: "pm-hidden-pkg", Version: "1.0.0",
		PURL: "pkg:npm/pm-hidden-pkg@1.0.0", Relationship: "direct", Scope: "runtime",
		Locator: "package-lock.json:pm-hidden-pkg@1.0.0", Parser: "npm",
	}}); err != nil {
		t.Fatalf("ReplaceDependencyOccurrences: %v", err)
	}
	engineSpec, isoSpec := quickScanEngineAndIsolation("", false)
	normOut := evidence.NormalizedOutput{
		Schema:   evidence.NormalizedSchema,
		ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Packages: []evidence.NormalizedPackage{{Ecosystem: "npm", Name: "pm-hidden-pkg", Version: "1.0.0", PURL: "pkg:npm/pm-hidden-pkg@1.0.0", SourcePath: "package-lock.json", SourceType: "lockfile"}},
		Findings: []evidence.NormalizedFinding{{ID: "GHSA-pm01-hide-test", Summary: "Test advisory", Severity: "HIGH", PackagePURL: "pkg:npm/pm-hidden-pkg@1.0.0", PackageName: "pm-hidden-pkg", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json", FixedVersions: []string{"1.0.1"}}},
	}
	if _, _, err := srv.persistNormalizedScanRecord(
		ctx, owner.OrgID, owner.ID, alpha.ID,
		string(scancontract.ScanDependencyVulnerabilities),
		scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snap.ID, Reference: sha},
		engineSpec,
		isoSpec,
		"pm-test-scan-"+uuid.NewString(),
		evidence.NormalizedSchema, normOut,
		store.ScanEvidenceInput{
			InputScope: "repository-snapshot", CommitSHA: sha, Branch: "main",
			Packages: []store.ScanPackage{{Ecosystem: "npm", Name: "pm-hidden-pkg", Version: "1.0.0", PURL: "pkg:npm/pm-hidden-pkg@1.0.0", SourcePath: "package-lock.json", SourceType: "lockfile"}},
			Findings: []store.ScanFinding{{VulnerabilityID: "GHSA-pm01-hide-test", Summary: "Test advisory", Severity: "HIGH", PackagePURL: "pkg:npm/pm-hidden-pkg@1.0.0", PackageName: "pm-hidden-pkg", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json", FixedVersions: []string{"1.0.1"}}},
		},
		time.Now().UTC(),
	); err != nil {
		t.Fatalf("persistNormalizedScanRecord: %v", err)
	}

	// Drain initial queued inventory jobs so assertions on newly queued jobs are exact.
	_, _ = st.Pool().Exec(ctx, `DELETE FROM jobs WHERE org_id = $1`, owner.OrgID)

	// 1. Invalid status returns 400.
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/projects/"+alpha.ID.String(), map[string]any{"status": "removed"}, nil, ownerCookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Non-admin RBAC and cross-tenant isolation.
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/projects/"+alpha.ID.String(), nil, nil, memberCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member delete got %d want 403", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/project-actions/bulk", map[string]any{"project_ids": []string{alpha.ID.String()}, "action": "hide"}, nil, memberCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member bulk got %d want 403", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/project-exclusions", map[string]any{"repo_full_name": "acme/x"}, nil, memberCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member exclusion create got %d want 403", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/connections/"+conn.ID.String(), map[string]any{"skip_archived_repos": true}, nil, memberCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("member connection patch got %d want 403", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+alpha.ID.String(), nil, nil, otherCookie); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get project got %d want 404", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/projects/"+alpha.ID.String(), nil, nil, otherCookie); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete project got %d want 404", rec.Code)
	}

	// 3. Hide alpha: excluded from portfolio views, still readable directly & via include_hidden=true.
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/projects/"+alpha.ID.String(), map[string]any{"hidden": true}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("hide alpha got %d body=%s", rec.Code, rec.Body.String())
	}
	assertAbsent := func(path, needle string) {
		t.Helper()
		rec := doJSONRequest(srv, http.MethodGet, path, nil, nil, ownerCookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), needle) {
			t.Fatalf("GET %s leaked hidden project marker %q: %s", path, needle, rec.Body.String())
		}
	}
	assertAbsent("/api/v1/projects", "acme/alpha")
	assertAbsent("/api/v1/board/bootstrap", "pm-hidden-pkg")
	assertAbsent("/api/v1/findings/packages", "pm-hidden-pkg")
	assertAbsent("/api/v1/reports/portfolio", "acme/alpha")
	assertAbsent("/api/v1/dependency-packages", "pm-hidden-pkg")
	assertAbsent("/api/v1/security-graph", "pm-hidden-pkg")

	ovRec := doJSONRequest(srv, http.MethodGet, "/api/v1/overview", nil, nil, ownerCookie)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("overview status=%d", ovRec.Code)
	}
	var ov struct {
		Overview map[string]int `json:"overview"`
	}
	_ = json.Unmarshal(ovRec.Body.Bytes(), &ov)
	if ov.Overview["projects"] != 1 {
		t.Fatalf("overview projects=%d want 1 (beta only)", ov.Overview["projects"])
	}

	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+alpha.ID.String(), nil, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("direct GET hidden alpha got %d", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects?include_hidden=true", nil, nil, ownerCookie); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "acme/alpha") {
		t.Fatalf("include_hidden GET failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Disable alpha: blocks quick scan & scan start with 409 project_disabled; skipped by DueScanSchedules.
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/projects/"+alpha.ID.String(), map[string]any{"status": "disabled"}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("disable alpha got %d body=%s", rec.Code, rec.Body.String())
	}
	for _, ep := range []struct {
		path string
		body map[string]any
	}{
		{"/api/v1/projects/" + alpha.ID.String() + "/scans/quick", nil},
		{"/api/v1/projects/" + alpha.ID.String() + "/scans", map[string]any{"scan_type": "dependency-vulnerabilities"}},
	} {
		rec := doJSONRequest(srv, http.MethodPost, ep.path, ep.body, nil, ownerCookie)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "project_disabled") {
			t.Fatalf("POST %s on disabled project got %d body=%s", ep.path, rec.Code, rec.Body.String())
		}
	}
	if _, err := st.UpsertScanSchedule(ctx, store.ScanSchedule{
		OrgID: owner.OrgID, ProjectID: alpha.ID, ScanType: "dependency-vulnerabilities",
		Enabled: true, IntervalSeconds: 3600, NextRunAt: time.Now().UTC().Add(-time.Minute), CreatedBy: &owner.ID,
	}); err != nil {
		t.Fatalf("UpsertScanSchedule: %v", err)
	}
	due, err := st.DueScanSchedules(ctx, time.Now().UTC(), 20)
	if err != nil {
		t.Fatalf("DueScanSchedules: %v", err)
	}
	for _, s := range due {
		if s.ProjectID == alpha.ID {
			t.Fatalf("DueScanSchedules returned disabled project %s", alpha.ID)
		}
	}

	// 5. Re-sync with GitHub "All repositories" preserves hidden=true and status='disabled' and enqueues zero inventory jobs for alpha.
	if err := srv.performConnectionSync(ctx, owner.OrgID, conn.ID, nil); err != nil {
		t.Fatalf("resync failed: %v", err)
	}
	alphaAfter, err := st.ProjectByID(ctx, owner.OrgID, alpha.ID)
	if err != nil {
		t.Fatalf("ProjectByID after resync: %v", err)
	}
	if !alphaAfter.Hidden || alphaAfter.Status != "disabled" {
		t.Fatalf("resync overwrote lifecycle flags: hidden=%v status=%s", alphaAfter.Hidden, alphaAfter.Status)
	}
	var alphaJobs int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*)::int FROM jobs WHERE org_id=$1 AND project_id=$2 AND type='project.inventory'`, owner.OrgID, alpha.ID).Scan(&alphaJobs); err != nil {
		t.Fatalf("count alpha jobs: %v", err)
	}
	if alphaJobs != 0 {
		t.Fatalf("disabled alpha got %d inventory jobs on resync", alphaJobs)
	}

	// 6. Delete alpha with default block_resync=true; rename repo on GitHub keeping external_repo_id=1001; resync & push webhook must NOT re-import.
	delRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/projects/"+alpha.ID.String()+"?reason=Fork", nil, nil, ownerCookie)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete alpha got %d body=%s", delRec.Code, delRec.Body.String())
	}
	var delResp struct {
		Deleted   bool                        `json:"deleted"`
		Exclusion *store.ProjectSyncExclusion `json:"exclusion"`
	}
	_ = json.Unmarshal(delRec.Body.Bytes(), &delResp)
	if !delResp.Deleted || delResp.Exclusion == nil || delResp.Exclusion.ExternalRepoID != "1001" {
		t.Fatalf("unexpected delete response: %s", delRec.Body.String())
	}

	ghMu.Lock()
	ghRepos = []map[string]any{
		{"id": 1001, "name": "alpha-renamed", "full_name": "acme/alpha-renamed", "html_url": "https://github.com/acme/alpha-renamed", "default_branch": "main", "private": false, "archived": false},
		{"id": 1002, "name": "beta", "full_name": "acme/beta", "html_url": "https://github.com/acme/beta", "default_branch": "main", "private": false, "archived": false},
		{"id": 1003, "name": "old-archived", "full_name": "acme/old-archived", "html_url": "https://github.com/acme/old-archived", "default_branch": "main", "private": false, "archived": true},
	}
	ghMu.Unlock()

	// Enable skip_archived_repos so acme/old-archived is skipped too.
	if rec := doJSONRequest(srv, http.MethodPatch, "/api/v1/connections/"+conn.ID.String(), map[string]any{"skip_archived_repos": true}, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("patch connection got %d body=%s", rec.Code, rec.Body.String())
	}
	if err := srv.performConnectionSync(ctx, owner.OrgID, conn.ID, nil); err != nil {
		t.Fatalf("post-delete resync failed: %v", err)
	}
	if _, err := st.ProjectByRepo(ctx, owner.OrgID, "github", "acme/alpha-renamed"); err == nil {
		t.Fatal("excluded repo was re-imported after rename")
	}
	if _, err := st.ProjectByRepo(ctx, owner.OrgID, "github", "acme/old-archived"); err == nil {
		t.Fatal("new archived repo was imported despite skip_archived_repos=true")
	}

	// Push webhook for excluded repo is ignored cleanly.
	pushBody, _ := json.Marshal(map[string]any{
		"ref":          "refs/heads/main",
		"after":        strings.Repeat("d", 40),
		"installation": map[string]any{"id": 991001},
		"repository":   map[string]any{"full_name": "acme/alpha", "default_branch": "main"},
	})
	stCode, stDetail := srv.processPushEvent(ctx, owner.OrgID, pushBody)
	if stCode != "ignored" || !strings.Contains(stDetail, "excluded") {
		t.Fatalf("push event for excluded repo got %q (%q)", stCode, stDetail)
	}

	// 7. Remove exclusion -> next resync cleanly re-imports alpha-renamed.
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/project-exclusions/"+delResp.Exclusion.ID.String(), nil, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("delete exclusion got %d body=%s", rec.Code, rec.Body.String())
	}
	if err := srv.performConnectionSync(ctx, owner.OrgID, conn.ID, nil); err != nil {
		t.Fatalf("post-unexclude resync failed: %v", err)
	}
	if _, err := st.ProjectByRepo(ctx, owner.OrgID, "github", "acme/alpha-renamed"); err != nil {
		t.Fatalf("expected acme/alpha-renamed to re-import after exclusion removal: %v", err)
	}

	// 8. Bulk actions: hide, disable, enable, delete beta with exclusion.
	for _, action := range []string{"hide", "unhide", "disable", "enable", "delete"} {
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/project-actions/bulk", map[string]any{
			"project_ids":  []string{beta.ID.String()},
			"action":       action,
			"block_resync": true,
			"reason":       "bulk-test",
		}, nil, ownerCookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("bulk %s got %d body=%s", action, rec.Code, rec.Body.String())
		}
	}
	if _, err := st.ProjectByID(ctx, owner.OrgID, beta.ID); err == nil {
		t.Fatal("expected beta to be deleted by bulk action")
	}
	excls, err := st.ProjectSyncExclusions(ctx, owner.OrgID)
	if err != nil {
		t.Fatalf("ProjectSyncExclusions: %v", err)
	}
	foundBeta := false
	for _, e := range excls {
		if e.RepoFullName == "acme/beta" {
			foundBeta = true
		}
	}
	if !foundBeta {
		t.Fatalf("expected acme/beta exclusion after bulk delete, got %+v", excls)
	}
}
