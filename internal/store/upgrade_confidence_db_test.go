//go:build dbtest

package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/updatecontract"
	"github.com/dvorinka/parcelot/internal/upgradeconfidence"
)

func TestUpgradeConfidenceFactsSemverDistance(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)

	// Use a unique package name so the release cache from other tests does not interfere.
	pkg := "pkg-" + uuid.NewString()[:8]
	facts, err := st.UpgradeConfidenceFacts(ctx, orgID, "npm", pkg, "4.18.0", "4.21.0", nil)
	if err != nil {
		t.Fatalf("UpgradeConfidenceFacts: %v", err)
	}
	if !facts.SemverDistance.Parseable {
		t.Fatal("expected parseable semver distance")
	}
	if facts.SemverDistance.UpdateType != "minor" {
		t.Errorf("UpdateType = %q, want minor", facts.SemverDistance.UpdateType)
	}
	if facts.SemverDistance.MinorsBehind != 3 {
		t.Errorf("MinorsBehind = %d, want 3", facts.SemverDistance.MinorsBehind)
	}
	if facts.ReleaseAge != nil {
		t.Error("ReleaseAge should be nil when nothing is cached")
	}
	if len(facts.OtherRepositories) != 0 {
		t.Errorf("OtherRepositories should be empty, got %d records", len(facts.OtherRepositories))
	}
}

func TestUpgradeConfidenceFactsUnparseableVersions(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)

	facts, err := st.UpgradeConfidenceFacts(ctx, orgID, "npm", "express", "latest", "abc", nil)
	if err != nil {
		t.Fatalf("UpgradeConfidenceFacts: %v", err)
	}
	if facts.SemverDistance.Parseable {
		t.Error("expected unparseable semver distance")
	}
	if facts.SemverDistance.UpdateType != "unknown" {
		t.Errorf("UpdateType = %q, want unknown", facts.SemverDistance.UpdateType)
	}
}

func TestReleaseInfoCacheRoundTrip(t *testing.T) {
	st, ctx := openDBTestStore(t)

	pkg := "cache-pkg-" + uuid.NewString()[:8]
	releasedAt := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	info := upgradeconfidence.ReleaseInfo{
		Ecosystem:   "npm",
		PackageName: pkg,
		Version:     "4.21.0",
		ReleasedAt:  &releasedAt,
		Source:      "registry.npmjs.org",
	}
	if err := st.CacheReleaseInfo(ctx, info); err != nil {
		t.Fatalf("CacheReleaseInfo: %v", err)
	}

	got, err := st.GetCachedReleaseInfo(ctx, "npm", pkg, "4.21.0")
	if err != nil {
		t.Fatalf("GetCachedReleaseInfo: %v", err)
	}
	if got == nil {
		t.Fatal("expected cached release info, got nil")
	}
	if got.ReleasedAt == nil || !got.ReleasedAt.Equal(releasedAt) {
		t.Errorf("ReleasedAt = %v, want %v", got.ReleasedAt, releasedAt)
	}
	if got.Source != "registry.npmjs.org" {
		t.Errorf("Source = %q, want registry.npmjs.org", got.Source)
	}

	// Cache miss returns nil, not an error.
	miss, err := st.GetCachedReleaseInfo(ctx, "npm", "nonexistent-"+uuid.NewString()[:8], "1.0.0")
	if err != nil {
		t.Fatalf("GetCachedReleaseInfo miss: %v", err)
	}
	if miss != nil {
		t.Error("expected nil for cache miss")
	}

	// Upsert overwrites.
	newer := time.Date(2025, 7, 1, 0, 0, 0, 0, time.UTC)
	info.ReleasedAt = &newer
	if err := st.CacheReleaseInfo(ctx, info); err != nil {
		t.Fatalf("CacheReleaseInfo upsert: %v", err)
	}
	got2, err := st.GetCachedReleaseInfo(ctx, "npm", pkg, "4.21.0")
	if err != nil {
		t.Fatalf("GetCachedReleaseInfo after upsert: %v", err)
	}
	if got2 == nil || got2.ReleasedAt == nil || !got2.ReleasedAt.Equal(newer) {
		t.Errorf("after upsert ReleasedAt = %v, want %v", got2.ReleasedAt, newer)
	}
}

func TestFindOtherRepositoriesFromUpdateRequests(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "merged-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "merged-b", "active")
	pkg := "merged-pkg-" + uuid.NewString()[:8]

	// Project A has a pr_opened update request targeting the unique package.
	commitSHA := strings.Repeat("a", 40)
	engine := updatecontract.EngineSpec{Name: "renovate", Version: "39.0.0", PolicySHA256: strings.Repeat("b", 64)}
	planIso := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	digest, err := updatecontract.WorkEnvelope{
		Contract:  updatecontract.Version,
		OrgID:     orgID,
		ProjectID: projA.ID,
		CommitSHA: commitSHA,
		Engine:    engine,
		Isolation: planIso,
	}.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	engJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(planIso)
	patches := []updatecontract.TargetPatch{
		{Ecosystem: "npm", PackageName: pkg, TargetVersion: "4.21.0", SourcePath: "package.json"},
	}
	req, err := st.CreateUpdatePlanRequest(ctx, UpdateRequest{
		ID:             uuid.New(),
		OrgID:          orgID,
		ProjectID:      projA.ID,
		CommitSHA:      commitSHA,
		Engine:         engJSON,
		Policy:         json.RawMessage(`{}`),
		Isolation:      isoJSON,
		InputDigest:    digest,
		IdempotencyKey: "upd-merged-" + uuid.NewString(),
		RequestedBy:    &userID,
		EngineName:     "lockfile-regen",
		TargetPatches:  patches,
	})
	if err != nil {
		t.Fatalf("CreateUpdatePlanRequest: %v", err)
	}
	// Force status to pr_opened (normally set by CompleteUpdateRun).
	if _, err := st.pool.Exec(ctx, `UPDATE update_requests SET status='pr_opened', pr_url='https://github.com/octo/merged-a/pull/1' WHERE id=$1`, req.ID); err != nil {
		t.Fatalf("set pr_opened: %v", err)
	}

	// Query from project B's perspective: should find project A.
	records, err := st.FindOtherRepositories(ctx, orgID, "npm", pkg, "4.21.0", &projB.ID)
	if err != nil {
		t.Fatalf("FindOtherRepositories: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].ProjectID != projA.ID {
		t.Errorf("ProjectID = %s, want %s", records[0].ProjectID, projA.ID)
	}
	if records[0].Status != "pr_opened" {
		t.Errorf("Status = %q, want pr_opened", records[0].Status)
	}
	if records[0].Source != "update_requests" {
		t.Errorf("Source = %q, want update_requests", records[0].Source)
	}

	// Query from project A's perspective (excluding itself): should find nothing.
	recordsSelf, err := st.FindOtherRepositories(ctx, orgID, "npm", pkg, "4.21.0", &projA.ID)
	if err != nil {
		t.Fatalf("FindOtherRepositories self-exclude: %v", err)
	}
	if len(recordsSelf) != 0 {
		t.Errorf("expected 0 records when excluding self, got %d", len(recordsSelf))
	}

	// Wrong version: should find nothing.
	recordsWrong, err := st.FindOtherRepositories(ctx, orgID, "npm", pkg, "9.99.9", &projB.ID)
	if err != nil {
		t.Fatalf("FindOtherRepositories wrong version: %v", err)
	}
	if len(recordsWrong) != 0 {
		t.Errorf("expected 0 records for wrong version, got %d", len(recordsWrong))
	}
}

func TestFindOtherRepositoriesFromRenovatePlanCandidate(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "renovate-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "renovate-b", "active")
	pkg := "renovate-pkg-" + uuid.NewString()[:8]

	commitSHA := strings.Repeat("e", 40)
	engine := updatecontract.EngineSpec{Name: "renovate", Version: "39.0.0", PolicySHA256: strings.Repeat("f", 64)}
	planIso := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	digest, err := updatecontract.WorkEnvelope{
		Contract:  updatecontract.Version,
		OrgID:     orgID,
		ProjectID: projA.ID,
		CommitSHA: commitSHA,
		Engine:    engine,
		Isolation: planIso,
	}.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	engJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(planIso)
	req, err := st.CreateUpdatePlanRequest(ctx, UpdateRequest{
		ID:             uuid.New(),
		OrgID:          orgID,
		ProjectID:      projA.ID,
		CommitSHA:      commitSHA,
		Engine:         engJSON,
		Policy:         json.RawMessage(`{}`),
		Isolation:      isoJSON,
		InputDigest:    digest,
		IdempotencyKey: "upd-renovate-" + uuid.NewString(),
		RequestedBy:    &userID,
		EngineName:     "renovate",
	})
	if err != nil {
		t.Fatalf("CreateUpdatePlanRequest: %v", err)
	}
	planPayload := `{"schema":"parcelot.update.plan.v1","candidates":[{"package_name":"` + pkg + `","ecosystem":"npm","from_version":"1.0.0","to_version":"2.0.0","update_type":"major","branch":"renovate/` + pkg + `","source_path":"package.json"}]}`
	if _, err := st.pool.Exec(ctx, `UPDATE update_requests SET status='pr_opened', pr_url='https://github.com/octo/renovate-a/pull/9', plan_payload=$2::jsonb WHERE id=$1`, req.ID, planPayload); err != nil {
		t.Fatalf("set pr_opened with plan payload: %v", err)
	}
	records, err := st.FindOtherRepositories(ctx, orgID, "npm", pkg, "2.0.0", &projB.ID)
	if err != nil {
		t.Fatalf("FindOtherRepositories: %v", err)
	}
	if len(records) != 1 || records[0].ProjectID != projA.ID || records[0].Status != "pr_opened" {
		t.Fatalf("renovate candidate evidence = %+v, want one pr_opened record for project A", records)
	}
}

func TestFindOtherRepositoriesFromAutomationItems(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "auto-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "auto-b", "active")
	pkg := "auto-pkg-" + uuid.NewString()[:8]

	// Project A has a merged github_automation_item for the unique package.
	closedAt := time.Now().UTC()
	_, err := st.pool.Exec(ctx, `
		INSERT INTO github_automation_items (org_id, project_id, kind, dedup_key, status, title,
			external_number, external_url, package_name, ecosystem, target_version, closed_at)
		VALUES ($1,$2,'pull_request',$3,'merged','chore: bump dep',42,'https://github.com/octo/auto-a/pull/42',
			$4,'npm','4.17.21',$5)`,
		orgID, projA.ID, pkg+"-npm-4.17.21-"+uuid.NewString()[:8], pkg, closedAt)
	if err != nil {
		t.Fatalf("insert automation item: %v", err)
	}

	records, err := st.FindOtherRepositories(ctx, orgID, "npm", pkg, "4.17.21", &projB.ID)
	if err != nil {
		t.Fatalf("FindOtherRepositories: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].ProjectID != projA.ID {
		t.Errorf("ProjectID = %s, want %s", records[0].ProjectID, projA.ID)
	}
	if records[0].Status != "merged" {
		t.Errorf("Status = %q, want merged", records[0].Status)
	}
	if records[0].Source != "github_automation_items" {
		t.Errorf("Source = %q, want github_automation_items", records[0].Source)
	}
	if records[0].PRURL != "https://github.com/octo/auto-a/pull/42" {
		t.Errorf("PRURL = %q", records[0].PRURL)
	}
}

func TestUpgradeConfidenceFactsAssemblesAllSignals(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projA := newDBTestProject(t, st, ctx, orgID, "full-a", "active")
	projB := newDBTestProject(t, st, ctx, orgID, "full-b", "active")
	pkg := "full-pkg-" + uuid.NewString()[:8]

	// Cache a release timestamp for the target version.
	releasedAt := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
	if err := st.CacheReleaseInfo(ctx, upgradeconfidence.ReleaseInfo{
		Ecosystem:   "npm",
		PackageName: pkg,
		Version:     "4.21.0",
		ReleasedAt:  &releasedAt,
		Source:      "registry.npmjs.org",
	}); err != nil {
		t.Fatalf("CacheReleaseInfo: %v", err)
	}

	// Project A has a pr_opened update request for the unique package.
	commitSHA := strings.Repeat("c", 40)
	engine := updatecontract.EngineSpec{Name: "renovate", Version: "39.0.0", PolicySHA256: strings.Repeat("d", 64)}
	planIso := updatecontract.DefaultIsolation(updatecontract.PhasePlan)
	digest, err := updatecontract.WorkEnvelope{
		Contract:  updatecontract.Version,
		OrgID:     orgID,
		ProjectID: projA.ID,
		CommitSHA: commitSHA,
		Engine:    engine,
		Isolation: planIso,
	}.ComputeInputDigest()
	if err != nil {
		t.Fatalf("ComputeInputDigest: %v", err)
	}
	engJSON, _ := json.Marshal(engine)
	isoJSON, _ := json.Marshal(planIso)
	req, err := st.CreateUpdatePlanRequest(ctx, UpdateRequest{
		ID:             uuid.New(),
		OrgID:          orgID,
		ProjectID:      projA.ID,
		CommitSHA:      commitSHA,
		Engine:         engJSON,
		Policy:         json.RawMessage(`{}`),
		Isolation:      isoJSON,
		InputDigest:    digest,
		IdempotencyKey: "upd-full-" + uuid.NewString(),
		RequestedBy:    &userID,
		EngineName:     "lockfile-regen",
		TargetPatches: []updatecontract.TargetPatch{
			{Ecosystem: "npm", PackageName: pkg, TargetVersion: "4.21.0", SourcePath: "package.json"},
		},
	})
	if err != nil {
		t.Fatalf("CreateUpdatePlanRequest: %v", err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE update_requests SET status='pr_opened', pr_url='https://github.com/octo/full-a/pull/7' WHERE id=$1`, req.ID); err != nil {
		t.Fatalf("set pr_opened: %v", err)
	}

	// Assemble facts from project B's perspective.
	facts, err := st.UpgradeConfidenceFacts(ctx, orgID, "npm", pkg, "4.18.0", "4.21.0", &projB.ID)
	if err != nil {
		t.Fatalf("UpgradeConfidenceFacts: %v", err)
	}

	// Semver distance.
	if facts.SemverDistance.UpdateType != "minor" || facts.SemverDistance.MinorsBehind != 3 {
		t.Errorf("semver distance = %+v, want minor/3", facts.SemverDistance)
	}

	// Release age from cache.
	if facts.ReleaseAge == nil {
		t.Fatal("ReleaseAge should be populated from cache")
	}
	if facts.ReleaseAge.ReleasedAt == nil || !facts.ReleaseAge.ReleasedAt.Equal(releasedAt) {
		t.Errorf("ReleasedAt = %v, want %v", facts.ReleaseAge.ReleasedAt, releasedAt)
	}

	// Other repository evidence.
	if len(facts.OtherRepositories) != 1 {
		t.Fatalf("expected 1 other-repository record, got %d", len(facts.OtherRepositories))
	}
	if facts.OtherRepositories[0].ProjectID != projA.ID {
		t.Errorf("other repository ProjectID = %s, want %s", facts.OtherRepositories[0].ProjectID, projA.ID)
	}
}
