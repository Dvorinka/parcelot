//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestPackageRiskSurfaceInventoryRiskyAndShieldEventsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-risk-surface-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	projectA, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "risk-a-" + uuid.NewString()[:8], Name: "risk-a",
		Provider: "github", RepoFullName: "acme/risk-a", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	projectB, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "risk-b-" + uuid.NewString()[:8], Name: "risk-b",
		Provider: "github", RepoFullName: "acme/risk-b", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	seed := func(project store.Project, files map[string]string) {
		paths := make([]string, 0, len(files))
		for path := range files {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		entriesIn := make([]store.RepositoryFileEntry, 0, len(paths))
		for _, path := range paths {
			entriesIn = append(entriesIn, store.RepositoryFileEntry{
				Path: path, EntryType: "blob", Mode: "100644", BlobSHA: strings.Repeat("c", 40),
				Ecosystem: "npm", FileKind: "lockfile",
			})
		}
		snap, err := st.PutRepositorySnapshot(ctx, store.RepositorySnapshot{
			OrgID: owner.OrgID, ProjectID: project.ID, Provider: "github", DefaultBranch: "main",
			CommitSHA: strings.Repeat("a", 40), TreeSHA: strings.Repeat("b", 40),
		}, entriesIn)
		if err != nil {
			t.Fatalf("PutRepositorySnapshot: %v", err)
		}
		entries, err := st.RepositoryDependencyEntries(ctx, owner.OrgID, snap.ID)
		if err != nil || len(entries) != len(paths) {
			t.Fatalf("RepositoryDependencyEntries: %d %v", len(entries), err)
		}
		for _, entry := range entries {
			version := files[entry.Path]
			ing, err := st.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
				OrgID: owner.OrgID, SnapshotID: snap.ID, FileEntryID: entry.ID,
				Status: "fetched", MaxBytes: 1 << 20,
			})
			if err != nil {
				t.Fatalf("PutManifestFileIngestion: %v", err)
			}
			if err := st.ReplaceDependencyOccurrences(ctx, ing, []store.DependencyOccurrenceInput{{
				Ecosystem: "npm", Name: "fixture-risk", Version: version,
				PURL: "pkg:npm/fixture-risk@" + version, Relationship: "direct", Scope: "runtime",
				ResolvedVersion: version, Locator: "fixture", Parser: "parcelot-dependency-parser/5",
			}}); err != nil {
				t.Fatalf("ReplaceDependencyOccurrences: %v", err)
			}
		}
	}
	seed(projectA, map[string]string{"package-lock.json": "1.2.3"})
	seed(projectB, map[string]string{"package-lock.json": "1.2.3", "apps/web/package-lock.json": "1.2.4"})

	postSignal := func(body map[string]any) {
		t.Helper()
		rec := doJSONRequest(srv, http.MethodPost, "/api/v1/risk-signals", body, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /risk-signals = %d: %s", rec.Code, rec.Body.String())
		}
	}
	purl := "pkg:npm/fixture-risk@1.2.3"
	postSignal(map[string]any{
		"signal_id": "pkg.malware.feed", "signal_version": "1.0.0", "subject_type": "package", "subject_key": purl,
		"severity": "critical", "confidence": "confirmed", "title": "Malicious package feed match",
		"explanation": "Recorded malicious entry", "license": "CC-BY-4.0",
		"evidence": []map[string]any{{"evidence_type": "advisory", "evidence_ref": "MAL-2026-0001", "description": "fixture feed entry"}},
	})
	postSignal(map[string]any{
		"signal_id": "pkg.install-script.present", "signal_version": "1.0.0", "subject_type": "package", "subject_key": "pkg:npm/fixture-risk@1.2.4",
		"severity": "high", "confidence": "high", "title": "Install script present",
		"explanation": "Recorded lifecycle hook", "license": "CC-BY-4.0",
		"evidence": []map[string]any{{"evidence_type": "package", "evidence_ref": "pkg:npm/fixture-risk@1.2.4"}},
	})
	postSignal(map[string]any{
		"signal_id": "pkg.license.policy", "signal_version": "1.0.0", "subject_type": "package", "subject_key": "pkg:npm/evil-package@1.0.0",
		"severity": "medium", "confidence": "medium", "title": "License policy concern",
		"explanation": "Recorded license concern", "license": "CC-BY-4.0",
		"evidence": []map[string]any{{"evidence_type": "package", "evidence_ref": "pkg:npm/evil-package@1.0.0"}},
	})
	pastObserved := time.Now().UTC().Add(-48 * time.Hour)
	pastExpires := time.Now().UTC().Add(-24 * time.Hour)
	postSignal(map[string]any{
		"signal_id": "pkg.typosquat.distance", "signal_version": "1.0.0", "subject_type": "package", "subject_key": "pkg:npm/old-package@1.0.0",
		"severity": "critical", "confidence": "medium", "title": "Expired typosquat signal",
		"explanation": "Expired fixture signal", "license": "CC-BY-4.0",
		"observed_at": pastObserved, "expires_at": pastExpires,
		"evidence": []map[string]any{{"evidence_type": "package", "evidence_ref": "pkg:npm/old-package@1.0.0"}},
	})

	// Package risk page carries identity, versions, repositories and evidence.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risk?subject_key="+purl, nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /packages/risk = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		SubjectKey string `json:"subject_key"`
		Package    *struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			Version   string `json:"version"`
		} `json:"package"`
		Signals      []risk.Signal                 `json:"signals"`
		Versions     []store.PackageRiskVersion    `json:"versions"`
		Repositories []store.PackageRiskRepository `json:"repositories"`
		Missing      []string                      `json:"missing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.SubjectKey != purl || page.Package == nil || page.Package.Ecosystem != "npm" || page.Package.Name != "fixture-risk" || page.Package.Version != "1.2.3" {
		t.Fatalf("package identity = %+v subject=%s", page.Package, page.SubjectKey)
	}
	if len(page.Signals) != 1 || len(page.Signals[0].Evidence) == 0 || page.Signals[0].DocsURL == "" || len(page.Missing) != 9 {
		t.Fatalf("signals=%d missing=%d", len(page.Signals), len(page.Missing))
	}
	versions := map[string]store.PackageRiskVersion{}
	for _, v := range page.Versions {
		versions[v.Version] = v
	}
	if versions["1.2.3"].ProjectCount != 2 || len(versions["1.2.3"].Repositories) != 2 || versions["1.2.4"].ProjectCount != 1 {
		t.Fatalf("versions = %+v", page.Versions)
	}
	if len(page.Repositories) != 2 {
		t.Fatalf("repositories = %+v", page.Repositories)
	}

	// Risky packages group active signals by PURL, exclude expired and filter.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risky?limit=10", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /packages/risky = %d: %s", rec.Code, rec.Body.String())
	}
	var risky struct {
		Packages []store.RiskyPackage      `json:"packages"`
		Summary  store.RiskyPackageSummary `json:"summary"`
		Page     struct{ Total int }       `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &risky); err != nil {
		t.Fatal(err)
	}
	if risky.Page.Total != 3 || risky.Summary.Total != 3 || risky.Summary.Critical != 1 || risky.Summary.High != 1 || risky.Summary.Medium != 1 {
		t.Fatalf("risky = %+v", risky)
	}
	if len(risky.Packages) != 3 || risky.Packages[0].SubjectKey != "pkg:npm/fixture-risk@1.2.3" || risky.Packages[0].Name != "fixture-risk" {
		t.Fatalf("risky packages = %+v", risky.Packages)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risky?signal_id=pkg.license.policy", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /packages/risky signal filter = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &risky); err != nil {
		t.Fatal(err)
	}
	if len(risky.Packages) != 1 || risky.Packages[0].SubjectKey != "pkg:npm/evil-package@1.0.0" {
		t.Fatalf("filtered risky = %+v", risky.Packages)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/packages/risky?q=fixture", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":2`) {
		t.Fatalf("q filter = %d: %s", rec.Code, rec.Body.String())
	}

	// Shield events decision filter and summary counts.
	for _, decision := range []string{"allow", "warn", "block"} {
		body := map[string]any{
			"manager": "npm", "ecosystem": "npm", "package_name": "fixture-risk", "package_version": "1.2.3",
			"purl": purl, "decision": decision, "reason": "fixture " + decision, "signals": []string{"pkg.malware.feed"},
			"source": "api", "offline": false, "fail_open": false, "override": decision == "allow",
		}
		if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/shield/events", body, nil, cookie); rec.Code != http.StatusCreated {
			t.Fatalf("POST shield event %s = %d: %s", decision, rec.Code, rec.Body.String())
		}
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/shield/events?decision=block&subject="+purl, nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /shield/events = %d: %s", rec.Code, rec.Body.String())
	}
	var events struct {
		Events  []store.AuditEvent       `json:"events"`
		Summary store.ShieldEventSummary `json:"summary"`
		Page    struct{ Total int }      `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil {
		t.Fatal(err)
	}
	if events.Page.Total != 1 || len(events.Events) != 1 || events.Summary.Total != 3 || events.Summary.Block != 1 || events.Summary.Warn != 1 || events.Summary.Allow != 1 {
		t.Fatalf("shield events = %+v", events)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/shield/events?decision=maybe", nil, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid decision = %d", rec.Code)
	}
}
