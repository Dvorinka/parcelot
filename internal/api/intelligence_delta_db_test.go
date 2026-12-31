//go:build dbtest

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/store"
)

func seedDeltaFinding(t *testing.T, st *store.Store, user store.User, projectID uuid.UUID, cve string) {
	t.Helper()
	ctx := t.Context()
	digest := strings.Repeat("b", 64)
	runID := uuid.New()
	if _, _, err := st.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID: user.OrgID, ProjectID: projectID, RequestedBy: user.ID,
		ScanRequestID: uuid.New(), ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
		Engine: scancontract.EngineSpec{Name: "parcelot-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			DisposableWorkspace: true, NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    digest,
		IdempotencyKey: "delta-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + user.OrgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 128, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: store.ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			Packages: []store.ScanPackage{{Ecosystem: "npm", Name: "fixture", Version: "1.0.0", PURL: "pkg:npm/fixture@1.0.0", SourcePath: "package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"runtime"}}},
			Findings: []store.ScanFinding{{VulnerabilityID: cve, Summary: "Fixture", Severity: "HIGH", RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: "pkg:npm/fixture@1.0.0", PackageName: "fixture", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json"}},
		},
	}); err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}
}

func kevFixtureDoc(actions map[string]string) []byte {
	doc := map[string]any{
		"title": "CISA Catalog", "catalogVersion": "2026.12.31", "dateReleased": "2026-12-31T00:00:00Z", "count": len(actions),
		"vulnerabilities": []map[string]any{
			{"cveID": "CVE-2026-1111", "vendorProject": "Vendor", "product": "Product", "vulnerabilityName": "Fixture one", "shortDescription": "Fixture one issue", "dateAdded": "2026-12-01", "dueDate": "2026-12-20", "requiredAction": actions["CVE-2026-1111"], "knownRansomwareCampaignUse": "Unknown", "cwes": []string{"CWE-79"}},
			{"cveID": "CVE-2026-2222", "vendorProject": "Vendor", "product": "Other", "vulnerabilityName": "Fixture two", "shortDescription": "Fixture two issue", "dateAdded": "2026-12-01", "dueDate": "2026-12-20", "requiredAction": actions["CVE-2026-2222"], "knownRansomwareCampaignUse": "Unknown", "cwes": []string{"CWE-89"}},
		},
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func TestIntelligenceDeltaSyncEventsDebounceMetricsAndSLO_DB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-delta-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	var mu sync.Mutex
	actions := map[string]string{"CVE-2026-1111": "Apply patch one", "CVE-2026-2222": "Apply patch two"}
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		doc := kevFixtureDoc(actions)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	defer fixture.Close()
	srv := New(&config.Config{
		Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080",
		IntelKEVURL: fixture.URL + "/kev.json",
	}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	projectA, err := st.UpsertProject(ctx, store.Project{OrgID: owner.OrgID, Slug: "delta-a-" + uuid.NewString()[:8], Name: "delta-a", Provider: "github", RepoFullName: "acme/delta-a", DefaultBranch: "main", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	projectB, err := st.UpsertProject(ctx, store.Project{OrgID: owner.OrgID, Slug: "delta-b-" + uuid.NewString()[:8], Name: "delta-b", Provider: "github", RepoFullName: "acme/delta-b", DefaultBranch: "main", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	seedDeltaFinding(t, st, owner, projectA.ID, "CVE-2026-1111")
	seedDeltaFinding(t, st, owner, projectB.ID, "CVE-2026-2222")

	syncKev := func() {
		t.Helper()
		start := time.Now()
		if err := srv.performIntelligenceSync(ctx, owner.OrgID, intel.KEVKey); err != nil {
			t.Fatalf("performIntelligenceSync: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("fixture sync exceeded 5s delta SLO: %s", elapsed)
		}
	}
	deltaResponse := func(query string) (events []map[string]any, runs []map[string]any, page map[string]any) {
		t.Helper()
		rec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/delta"+query, nil, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /intelligence/delta = %d: %s", rec.Code, rec.Body.String())
		}
		var doc struct {
			Events []map[string]any `json:"events"`
			Runs   []map[string]any `json:"runs"`
			Page   map[string]any   `json:"page"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Events, doc.Runs, doc.Page
	}
	eventTypes := func(events []map[string]any) map[string]int {
		out := map[string]int{}
		for _, ev := range events {
			out[fmt.Sprint(ev["event_type"])]++
		}
		return out
	}

	// First sync: both projects affected; typed events, run, metrics recorded.
	syncKev()
	events, runs, _ := deltaResponse("?source=cisa-kev&limit=100")
	types := eventTypes(events)
	for _, want := range []string{"advisory.added", "feed.synced", "match.added"} {
		if types[want] == 0 {
			t.Fatalf("first sync missing event %s in %v", want, types)
		}
	}
	if len(runs) != 1 || runs[0]["result"] != "applied" || runs[0]["affected_projects"].(float64) != 2 || runs[0]["changed_items"].(float64) != 2 {
		t.Fatalf("first run = %+v", runs)
	}
	if runs[0]["duration_ms"].(float64) > 5000 {
		t.Fatalf("first run duration_ms = %v", runs[0]["duration_ms"])
	}
	detail, _ := runs[0]["detail"].(map[string]any)
	if detail["slo_met"] != true {
		t.Fatalf("first run detail = %+v", detail)
	}
	source, _ := st.IntelligenceSourceByKey(ctx, owner.OrgID, intel.KEVKey)
	counts, _ := st.SourceMatchCounts(ctx, owner.OrgID, source.ID, []uuid.UUID{projectA.ID, projectB.ID})
	if counts[projectA.ID] != 1 || counts[projectB.ID] != 1 {
		t.Fatalf("first sync matches = %v", counts)
	}
	var bMatchID uuid.UUID
	var bCreated time.Time
	if err := st.Pool().QueryRow(ctx, `SELECT id, created_at FROM intelligence_matches WHERE org_id=$1 AND project_id=$2`, owner.OrgID, projectB.ID).Scan(&bMatchID, &bCreated); err != nil {
		t.Fatal(err)
	}
	metrics := doJSONRequest(srv, http.MethodGet, "/metrics", nil, nil)
	if metrics.Code != http.StatusOK || !strings.Contains(metrics.Body.String(), `parcelot_intelligence_delta_events_total{event_type="advisory.added"}`) ||
		!strings.Contains(metrics.Body.String(), `parcelot_intelligence_delta_runs_total{result="applied"}`) ||
		!strings.Contains(metrics.Body.String(), "parcelot_intelligence_delta_affected_projects_total") {
		t.Fatalf("/metrics missing delta metrics: %d %.800s", metrics.Code, metrics.Body.String())
	}

	// Debounce: unchanged resync records a debounced run and emits no advisory/match churn.
	syncKev()
	eventsAfterDebounce, runsAfterDebounce, _ := deltaResponse("?source=cisa-kev&limit=200")
	if len(runsAfterDebounce) < 2 || runsAfterDebounce[0]["result"] != "debounced" || runsAfterDebounce[0]["changed_items"].(float64) != 0 {
		t.Fatalf("debounced run = %+v", runsAfterDebounce)
	}
	if got := eventTypes(eventsAfterDebounce)["advisory.added"]; got != types["advisory.added"] {
		t.Fatalf("debounced sync emitted extra advisory.added events: before=%d after=%d", types["advisory.added"], got)
	}
	if eventTypes(eventsAfterDebounce)["feed.unchanged"] == 0 {
		t.Fatalf("debounced sync missing feed.unchanged event: %v", eventTypes(eventsAfterDebounce))
	}

	// Fixture advisory update changes only CVE-2026-1111: project A is re-evaluated, project B is untouched.
	mu.Lock()
	actions["CVE-2026-1111"] = "Apply updated patch one"
	mu.Unlock()
	beforeEvents, _, _ := deltaResponse("?source=cisa-kev&limit=200")
	beforeBEvents := 0
	for _, ev := range beforeEvents {
		if ev["project_id"] == projectB.ID.String() {
			beforeBEvents++
		}
	}
	syncKev()
	eventsAfter, runsAfter, _ := deltaResponse("?source=cisa-kev&limit=200")
	if runsAfter[0]["result"] != "applied" || runsAfter[0]["changed_items"].(float64) != 1 || runsAfter[0]["affected_projects"].(float64) != 1 {
		t.Fatalf("updated run = %+v", runsAfter[0])
	}
	foundChanged := false
	afterBEvents := 0
	for _, ev := range eventsAfter {
		if ev["event_type"] == "advisory.changed" && ev["external_id"] == "CVE-2026-1111" {
			foundChanged = true
		}
		if ev["project_id"] == projectB.ID.String() {
			afterBEvents++
		}
	}
	if !foundChanged {
		t.Fatalf("update missing advisory.changed CVE-2026-1111 event")
	}
	if afterBEvents != beforeBEvents {
		t.Fatalf("unrelated project B received delta events: before=%d after=%d", beforeBEvents, afterBEvents)
	}
	var afterBID uuid.UUID
	var afterBCreated time.Time
	if err := st.Pool().QueryRow(ctx, `SELECT id, created_at FROM intelligence_matches WHERE org_id=$1 AND project_id=$2`, owner.OrgID, projectB.ID).Scan(&afterBID, &afterBCreated); err != nil {
		t.Fatal(err)
	}
	if afterBID != bMatchID || !afterBCreated.Equal(bCreated) {
		t.Fatalf("unrelated project B match touched: before=%s/%s after=%s/%s", bMatchID, bCreated, afterBID, afterBCreated)
	}
	counts, _ = st.SourceMatchCounts(ctx, owner.OrgID, source.ID, []uuid.UUID{projectA.ID, projectB.ID})
	if counts[projectA.ID] != 1 || counts[projectB.ID] != 1 {
		t.Fatalf("updated matches = %v", counts)
	}
	filteredEvents, _, _ := deltaResponse("?event_type=advisory.changed&external_id=CVE-2026-1111")
	if len(filteredEvents) != 1 {
		t.Fatalf("filtered advisory.changed events = %+v", filteredEvents)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/delta?event_type=bogus", nil, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid event_type = %d", rec.Code)
	}
}
