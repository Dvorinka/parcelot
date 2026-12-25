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

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/store"
)

func seedFixWeekFinding(t *testing.T, st *store.Store, ctx context.Context, orgID, userID, projectID uuid.UUID, vulnerabilityID, idem string) {
	t.Helper()
	called := true
	sum := sha256.Sum256([]byte(idem))
	digest := hex.EncodeToString(sum[:])
	runID := uuid.New()
	if _, _, err := st.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID: orgID, ProjectID: projectID, RequestedBy: userID,
		ScanRequestID: uuid.New(), ScanRunID: runID,
		ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target:   scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
		Engine:   scancontract.EngineSpec{Name: "parcelot-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    digest,
		IdempotencyKey: idem,
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: store.ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			Packages: []store.ScanPackage{{
				Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
				SourcePath: "package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"runtime"},
			}},
			Findings: []store.ScanFinding{{
				VulnerabilityID: vulnerabilityID, Summary: "KEV fixture flaw", Severity: "CRITICAL",
				FixedVersions: []string{"4.17.21"}, RangeEvaluation: evidence.RangeConfirmedSemver,
				PackagePURL: "pkg:npm/lodash@4.17.20", PackageName: "lodash", PackageVersion: "4.17.20",
				Ecosystem: "npm", SourcePath: "package-lock.json",
				Called: &called, Reachability: "reachable", ReachabilitySource: "govulncheck",
			}},
		},
	}); err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}
	var findingID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `SELECT id FROM scan_findings WHERE org_id=$1 AND scan_run_id=$2 AND vulnerability_id=$3`,
		orgID, runID, vulnerabilityID).Scan(&findingID); err != nil {
		t.Fatalf("find scan finding: %v", err)
	}
	suffix := uuid.NewString()[:8]
	var sourceID, itemID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `INSERT INTO intelligence_sources
		(org_id, key, name, upstream_url, license, attribution, redistribution_class, transformer, normalization_version)
		VALUES ($1,'kev-'||$2,'CISA KEV','https://example.invalid/kev','public','CISA','green','kev',1) RETURNING id`,
		orgID, suffix).Scan(&sourceID); err != nil {
		t.Fatalf("insert intelligence source: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `INSERT INTO intelligence_items
		(org_id, source_id, external_id, kev_exploited, epss_score, raw, raw_sha256)
		VALUES ($1,$2,$3,true,0.97,'{}'::jsonb,$4) RETURNING id`,
		orgID, sourceID, vulnerabilityID, strings.Repeat("c", 64)).Scan(&itemID); err != nil {
		t.Fatalf("insert intelligence item: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO intelligence_matches
		(org_id, project_id, scan_finding_id, intelligence_item_id, match_type, confidence)
		VALUES ($1,$2,$3,$4,'direct_id','exact_scan_vulnerability_id')`,
		orgID, projectID, findingID, itemID); err != nil {
		t.Fatalf("insert intelligence match: %v", err)
	}
}

func TestFixThisWeekAPIQueueAndSafeFallbackDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	other := seedAuthOrgUser(t, st, ctx, password)
	srv := newAPIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	otherCookie := sessionCookieFromLogin(t, srv, other.Email, password)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM update_runs WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(bg, `DELETE FROM orgs WHERE id=$1`, owner.OrgID)
	})

	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "fix-week-" + uuid.NewString()[:8], Name: "fix-week",
		Provider: "github", RepoFullName: "acme/fix-week", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	seedAPIDependencySnapshot(t, st, ctx, owner.OrgID, project.ID, "package-lock.json", "npm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20")
	seedFixWeekFinding(t, st, ctx, owner.OrgID, owner.ID, project.ID, "CVE-2026-9901", "fix-week-snapshot-"+uuid.NewString())

	ciProject, _, err := st.EnsureCIProject(ctx, owner.OrgID, "github", "acme/fix-week-ci-"+uuid.NewString()[:6], "", "main")
	if err != nil {
		t.Fatalf("EnsureCIProject: %v", err)
	}
	seedFixWeekFinding(t, st, ctx, owner.OrgID, owner.ID, ciProject.ID, "CVE-2026-9902", "fix-week-ci-"+uuid.NewString())

	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/board/fix-this-week", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET fix-this-week = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []struct {
			Rank             int            `json:"rank"`
			ProjectID        uuid.UUID      `json:"project_id"`
			PackageName      string         `json:"package_name"`
			SuggestedVersion string         `json:"suggested_version"`
			Reachability     string         `json:"reachability"`
			KEVExploited     bool           `json:"kev_exploited"`
			Reason           string         `json:"reason"`
			RankReason       string         `json:"rank_reason"`
			Action           map[string]any `json:"action"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode fix-week: %v body=%s", err, rec.Body.String())
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("fix-week total=%d items=%d body=%s", page.Total, len(page.Items), rec.Body.String())
	}
	var queueItem, reviewItem *struct {
		Rank             int            `json:"rank"`
		ProjectID        uuid.UUID      `json:"project_id"`
		PackageName      string         `json:"package_name"`
		SuggestedVersion string         `json:"suggested_version"`
		Reachability     string         `json:"reachability"`
		KEVExploited     bool           `json:"kev_exploited"`
		Reason           string         `json:"reason"`
		RankReason       string         `json:"rank_reason"`
		Action           map[string]any `json:"action"`
	}
	for i := range page.Items {
		item := &page.Items[i]
		switch item.ProjectID {
		case project.ID:
			queueItem = item
		case ciProject.ID:
			reviewItem = item
		}
	}
	if queueItem == nil || reviewItem == nil {
		t.Fatalf("fix-week did not return both projects: %s", rec.Body.String())
	}
	if queueItem.SuggestedVersion != "4.17.21" || !queueItem.KEVExploited || queueItem.Reachability != "reachable" ||
		!strings.Contains(queueItem.Reason, "Exploited in the wild") || !strings.Contains(queueItem.RankReason, "KEV") {
		t.Fatalf("queue item = %+v", queueItem)
	}
	if queueItem.Action["kind"] != "queue_security_fix" || queueItem.Action["method"] != "POST" ||
		queueItem.Action["path"] != "/api/v1/projects/"+project.ID.String()+"/updates/security-fix" &&
			queueItem.Action["path"] != "/projects/"+project.ID.String()+"/updates/security-fix" {
		t.Fatalf("queue action = %+v", queueItem.Action)
	}
	if reviewItem.Action["kind"] != "review" || reviewItem.Action["href"] == nil ||
		!strings.Contains(reviewItem.Reason, "Repository snapshot is not available yet") {
		t.Fatalf("CI-only item must fall back to review, not a broken queue button: %+v", reviewItem)
	}

	body, _ := queueItem.Action["body"].(map[string]any)
	path, _ := queueItem.Action["path"].(string)
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1"+path, body, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST fix-week action = %d: %s", rec.Code, rec.Body.String())
	}
	var queued struct {
		UpdateRequest store.UpdateRequest `json:"update_request"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
		t.Fatalf("decode queued update request: %v", err)
	}
	if queued.UpdateRequest.ID == uuid.Nil || queued.UpdateRequest.ProjectID != project.ID ||
		queued.UpdateRequest.EngineName != "lockfile-regen" || len(queued.UpdateRequest.TargetPatches) != 1 ||
		queued.UpdateRequest.TargetPatches[0].PackageName != "lodash" ||
		queued.UpdateRequest.TargetPatches[0].TargetVersion != "4.17.21" {
		t.Fatalf("queued update request = %+v", queued.UpdateRequest)
	}

	for _, query := range []string{"?limit=0", "?limit=11", "?limit=nope"} {
		rec = doJSONRequest(srv, http.MethodGet, "/api/v1/board/fix-this-week"+query, nil, nil, cookie)
		if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_limit" {
			t.Fatalf("GET fix-week%s = %d %s", query, rec.Code, rec.Body.String())
		}
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/board/fix-this-week", nil, nil, otherCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("other org GET fix-week = %d: %s", rec.Code, rec.Body.String())
	}
	var otherPage struct {
		Total int   `json:"total"`
		Items []any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &otherPage); err != nil || otherPage.Total != 0 || otherPage.Items == nil {
		t.Fatalf("other org fix-week = %+v err=%v body=%s", otherPage, err, rec.Body.String())
	}
}
