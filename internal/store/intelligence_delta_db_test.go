//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func deltaItem(id string, kev bool, epss float64, aliases []string, rawTag string) IntelligenceItemInput {
	raw, _ := json.Marshal(map[string]string{"id": id, "tag": rawTag})
	return IntelligenceItemInput{
		ExternalID: id, Aliases: aliases, KEVExploited: kev, EPSSScore: &epss, EPSSPercentile: &epss,
		VulnerabilityName: "fixture " + rawTag, Raw: raw, RawSHA256: sha256Hex(raw),
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestIntelligenceDeltaIncrementalOnlyAffectedProjectsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	projectA := newDBTestProject(t, st, ctx, orgID, "delta-a", "active")
	projectB := newDBTestProject(t, st, ctx, orgID, "delta-b", "active")
	seedSucceededScanEvidence(t, st, ctx, orgID, projectA.ID, userID, []ScanFinding{{
		VulnerabilityID: "CVE-2026-1111", Severity: "HIGH", Aliases: []string{"GHSA-3333-4444-5555"},
		PackagePURL: "pkg:npm/a@1.0.0", PackageName: "a", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
	}})
	seedSucceededScanEvidence(t, st, ctx, orgID, projectB.ID, userID, []ScanFinding{{
		VulnerabilityID: "CVE-2026-2222", Severity: "MEDIUM",
		PackagePURL: "pkg:npm/b@1.0.0", PackageName: "b", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
	}})
	source, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "fixture-delta", Name: "Fixture delta", UpstreamURL: "https://example.invalid/feed",
		License: "CC-BY-4.0", Attribution: "Fixture", RedistributionClass: "attribution", Transformer: "fixture", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Initial sync adds one item matching each project.
	initial := []IntelligenceItemInput{
		deltaItem("CVE-2026-1111", false, 0.1, nil, "v1"),
		deltaItem("CVE-2026-2222", false, 0.1, nil, "v1"),
	}
	delta, count, err := st.ReplaceIntelligenceItemsDelta(ctx, orgID, source.ID, initial)
	if err != nil || count != 2 || len(delta.Added) != 2 || len(delta.AffectedProjectIDs) != 2 {
		t.Fatalf("initial delta=%+v count=%d err=%v", delta, count, err)
	}
	if err := st.RebuildIntelligenceMatchesForSourceProjects(ctx, orgID, source.ID, delta.AffectedProjectIDs); err != nil {
		t.Fatal(err)
	}
	counts, err := st.SourceMatchCounts(ctx, orgID, source.ID, []uuid.UUID{projectA.ID, projectB.ID})
	if err != nil || counts[projectA.ID] != 1 || counts[projectB.ID] != 1 {
		t.Fatalf("initial match counts=%v err=%v", counts, err)
	}
	var bMatchID uuid.UUID
	var bMatchCreated time.Time
	if err := st.Pool().QueryRow(ctx, `SELECT id, created_at FROM intelligence_matches WHERE org_id=$1 AND project_id=$2`, orgID, projectB.ID).Scan(&bMatchID, &bMatchCreated); err != nil {
		t.Fatal(err)
	}
	// Unchanged resync: zero changes, no affected projects, keeping match ids.
	unchanged, _, err := st.ReplaceIntelligenceItemsDelta(ctx, orgID, source.ID, initial)
	if err != nil || unchanged.HasChanges() || len(unchanged.AffectedProjectIDs) != 0 {
		t.Fatalf("unchanged delta=%+v err=%v", unchanged, err)
	}
	// Update CVE-1111 (advisory/KEV/EPSS change) and add an alias-matching item for project A only.
	updated := []IntelligenceItemInput{
		deltaItem("CVE-2026-1111", true, 0.9, []string{"CVE-2026-1111"}, "v2"),
		deltaItem("CVE-2026-2222", false, 0.1, nil, "v1"),
		deltaItem("GHSA-3333-4444-5555", false, 0.2, []string{"CVE-2026-1111"}, "alias"),
	}
	delta, _, err = st.ReplaceIntelligenceItemsDelta(ctx, orgID, source.ID, updated)
	if err != nil {
		t.Fatal(err)
	}
	if len(delta.Changed) != 1 || delta.Changed[0] != "CVE-2026-1111" || len(delta.Added) != 1 || delta.Added[0] != "GHSA-3333-4444-5555" {
		t.Fatalf("update delta = %+v", delta)
	}
	if len(delta.KEVChanged) != 1 || delta.KEVChanged[0] != "CVE-2026-1111" || len(delta.EPSSChanged) != 1 || delta.EPSSChanged[0] != "CVE-2026-1111" {
		t.Fatalf("kev/epss changes = %+v", delta)
	}
	if len(delta.AffectedProjectIDs) != 1 || delta.AffectedProjectIDs[0] != projectA.ID {
		t.Fatalf("affected projects = %v, want only project A %s", delta.AffectedProjectIDs, projectA.ID)
	}
	if err := st.RebuildIntelligenceMatchesForSourceProjects(ctx, orgID, source.ID, delta.AffectedProjectIDs); err != nil {
		t.Fatal(err)
	}
	counts, _ = st.SourceMatchCounts(ctx, orgID, source.ID, []uuid.UUID{projectA.ID, projectB.ID})
	if counts[projectA.ID] != 2 || counts[projectB.ID] != 1 {
		t.Fatalf("after update match counts=%v", counts)
	}
	var afterID uuid.UUID
	var afterCreated time.Time
	if err := st.Pool().QueryRow(ctx, `SELECT id, created_at FROM intelligence_matches WHERE org_id=$1 AND project_id=$2`, orgID, projectB.ID).Scan(&afterID, &afterCreated); err != nil {
		t.Fatal(err)
	}
	if afterID != bMatchID || !afterCreated.Equal(bMatchCreated) {
		t.Fatalf("unrelated project B match row was touched: before=%s/%s after=%s/%s", bMatchID, bMatchCreated, afterID, afterCreated)
	}
	// Removing an item affects only the project that could match it.
	delta, _, err = st.ReplaceIntelligenceItemsDelta(ctx, orgID, source.ID, updated[:2])
	if err != nil || len(delta.Removed) != 1 || delta.Removed[0] != "GHSA-3333-4444-5555" || len(delta.AffectedProjectIDs) != 1 || delta.AffectedProjectIDs[0] != projectA.ID {
		t.Fatalf("removal delta=%+v err=%v", delta, err)
	}
	if err := st.RebuildIntelligenceMatchesForSourceProjects(ctx, orgID, source.ID, delta.AffectedProjectIDs); err != nil {
		t.Fatal(err)
	}
	counts, _ = st.SourceMatchCounts(ctx, orgID, source.ID, []uuid.UUID{projectA.ID, projectB.ID})
	if counts[projectA.ID] != 1 || counts[projectB.ID] != 1 {
		t.Fatalf("after removal match counts=%v", counts)
	}
	// Delta events/runs persist and filter by org/source/type/project/external id.
	if err := st.InsertIntelligenceDeltaEvents(ctx, orgID, source.ID, source.Key, []IntelligenceDeltaEventInput{
		{SourceKey: source.Key, EventType: "advisory.changed", SubjectKey: "CVE-2026-1111", ExternalID: "CVE-2026-1111", Payload: map[string]any{"x": 1}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordIntelligenceDeltaRun(ctx, IntelligenceDeltaRun{OrgID: orgID, SourceID: &source.ID, SourceKey: source.Key, Result: "applied", ChangedItems: 1, AffectedProjects: 1, DurationMS: 12, Detail: json.RawMessage(`{"slo_met":true}`)}); err != nil {
		t.Fatal(err)
	}
	events, total, err := st.IntelligenceDeltaEvents(ctx, orgID, IntelligenceDeltaEventFilter{SourceKey: source.Key, EventType: "advisory.changed"})
	if err != nil || total != 1 || len(events) != 1 || events[0].ExternalID != "CVE-2026-1111" {
		t.Fatalf("delta events = %+v total=%d err=%v", events, total, err)
	}
	runs, err := st.IntelligenceDeltaRuns(ctx, orgID, 10)
	if err != nil || len(runs) != 1 || runs[0].Result != "applied" || runs[0].AffectedProjects != 1 {
		t.Fatalf("delta runs = %+v err=%v", runs, err)
	}
}
