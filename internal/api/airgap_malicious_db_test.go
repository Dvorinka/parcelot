//go:build dbtest

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestAirgapMaliciousFeedRoundTripAndFindingProvenanceDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-malicious-dbtest-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	project := seedUpdateProjectWithSnapshot(t, st, user, "malicious-airgap", false)

	ensureSource := func(key string) store.IntelligenceSource {
		def, ok := intel.Definition(key)
		if !ok {
			t.Fatalf("unknown source %q", key)
		}
		src, err := st.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
			OrgID: user.OrgID, Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL,
			License: def.License, Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		})
		if err != nil {
			t.Fatalf("EnsureIntelligenceSource(%s): %v", key, err)
		}
		return src
	}
	malSrc := ensureSource(intel.OpenSSFMaliciousKey)
	pypaSrc := ensureSource(intel.PyPAKey)
	modified := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	malItems := []store.IntelligenceItemInput{
		{
			ExternalID: "MAL-2026-7001", Product: "evil-one", Notes: "Severity: critical. Malicious package.",
			EvidenceURL: "https://osv.dev/vulnerability/MAL-2026-7001",
			Raw:         json.RawMessage(`{"id":"MAL-2026-7001","summary":"first malicious"}`), RawSHA256: strings.Repeat("1", 64),
			UpstreamModifiedAt: &modified,
		},
		{
			ExternalID: "MAL-2026-7002", Product: "evil-two", Notes: "Severity: critical. Malicious package.",
			EvidenceURL: "https://osv.dev/vulnerability/MAL-2026-7002",
			Raw:         json.RawMessage(`{"id":"MAL-2026-7002","summary":"second malicious"}`), RawSHA256: strings.Repeat("2", 64),
			UpstreamModifiedAt: &modified,
		},
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, malSrc.ID, malItems); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, malSrc.ID, 2, strings.Repeat("a", 64), "2026-12-30T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// PyPA is a large mirror (50k items in this fixture): export must include
	// only the exact MAL-* entry and mark the snapshot as a subset.
	pypaItems := []store.IntelligenceItemInput{
		{
			ExternalID: "PYSEC-2026-9999", Aliases: []string{"CVE-2026-99999"}, Notes: "Severity: high. PyPA advisory.",
			EvidenceURL: "https://osv.dev/vulnerability/PYSEC-2026-9999",
			Raw:         json.RawMessage(`{"id":"PYSEC-2026-9999"}`), RawSHA256: strings.Repeat("3", 64),
		},
		{
			ExternalID: "MAL-2026-7003", Aliases: []string{"GHSA-3333-4444-5555"}, Product: "evil-pypi",
			Notes:       "Severity: critical. Malicious PyPI package.",
			EvidenceURL: "https://osv.dev/vulnerability/MAL-2026-7003",
			Raw:         json.RawMessage(`{"id":"MAL-2026-7003","summary":"malicious pypi"}`), RawSHA256: strings.Repeat("4", 64),
		},
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, pypaSrc.ID, pypaItems); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, pypaSrc.ID, 50000, strings.Repeat("b", 64), "rev-pypa-online"); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	normOut := evidence.NormalizedOutput{
		Schema: evidence.NormalizedSchema, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Packages: []evidence.NormalizedPackage{{Ecosystem: "pypi", Name: "evil-pypi", Version: "1.0.0", PURL: "pkg:pypi/evil-pypi@1.0.0", SourcePath: "requirements.txt", SourceType: "lockfile", DependencyGroups: []string{}}},
		Findings: []evidence.NormalizedFinding{{
			ID: "MAL-2026-7003", Summary: "malicious package installed", Severity: "CRITICAL",
			SeveritySource: evidence.SeverityMaliciousPackage, RangeEvaluation: evidence.RangeUnauditedNoEvidence,
			PackagePURL: "pkg:pypi/evil-pypi@1.0.0", PackageName: "evil-pypi", PackageVersion: "1.0.0",
			Ecosystem: "pypi", SourcePath: "requirements.txt", FindingKind: "dependency_vulnerability", ReachabilityTier: "dependency",
		}},
	}
	evInput := store.ScanEvidenceInput{
		InputScope: "repository-snapshot",
		Packages:   []store.ScanPackage{{Ecosystem: "pypi", Name: "evil-pypi", Version: "1.0.0", PURL: "pkg:pypi/evil-pypi@1.0.0", SourcePath: "requirements.txt", SourceType: "lockfile", DependencyGroups: []string{}}},
		Findings: []store.ScanFinding{{
			VulnerabilityID: "MAL-2026-7003", Summary: "malicious package installed", Severity: "CRITICAL",
			SeveritySource: evidence.SeverityMaliciousPackage, RangeEvaluation: evidence.RangeUnauditedNoEvidence,
			PackagePURL: "pkg:pypi/evil-pypi@1.0.0", PackageName: "evil-pypi", PackageVersion: "1.0.0",
			Ecosystem: "pypi", SourcePath: "requirements.txt", FindingKind: "dependency_vulnerability", ReachabilityTier: "dependency",
		}},
	}
	reqRecord, evRecord, err := srv.persistNormalizedScanRecord(ctx, user.OrgID, user.ID, project.ID,
		string(scancontract.ScanDependencyVulnerabilities),
		scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: strings.Repeat("c", 64)},
		scancontract.EngineSpec{Name: "parcelot-osv", Version: "2.3.1", ConfigSHA256: strings.Repeat("d", 64)},
		scancontract.IsolationPolicy{NetworkPolicy: "none", CredentialMode: "none"},
		"malicious-dbtest-scan", evidence.NormalizedSchema, normOut, evInput, now)
	if err != nil {
		t.Fatalf("persist scan: %v", err)
	}
	if err := st.RebuildIntelligenceMatchesForScanRun(ctx, user.OrgID, project.ID, evRecord.ScanRunID); err != nil {
		t.Fatal(err)
	}

	// Finding carries malicious feed source provenance after matching.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+reqRecord.ID.String()+"/findings", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("findings = %d: %s", rec.Code, rec.Body.String())
	}
	var findingsPage struct {
		Findings []store.ScanFinding `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &findingsPage); err != nil {
		t.Fatal(err)
	}
	if len(findingsPage.Findings) != 1 {
		t.Fatalf("findings = %+v", findingsPage.Findings)
	}
	feeds, ok := findingsPage.Findings[0].SourceProvenance["malicious_feed"].([]any)
	if !ok || len(feeds) != 1 {
		t.Fatalf("finding malicious_feed provenance = %#v", findingsPage.Findings[0].SourceProvenance)
	}
	firstFeed, _ := feeds[0].(map[string]any)
	if firstFeed["source_key"] != intel.PyPAKey || firstFeed["license"] == "" || firstFeed["upstream_revision"] != "rev-pypa-online" ||
		firstFeed["evidence_url"] != "https://osv.dev/vulnerability/MAL-2026-7003" {
		t.Fatalf("finding malicious provenance entry = %#v", firstFeed)
	}
	// Kind=malware surfaces MAL-* entries across mirrors, not only the
	// OpenSSF/GitHub malware source.
	malRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/items?kind=malware", nil, nil, cookie)
	if malRec.Code != http.StatusOK {
		t.Fatalf("items malware = %d: %s", malRec.Code, malRec.Body.String())
	}
	var malBody struct {
		Items   []store.IntelligenceItemRecord `json:"items"`
		Summary store.IntelligenceItemsSummary `json:"summary"`
	}
	if err := json.Unmarshal(malRec.Body.Bytes(), &malBody); err != nil {
		t.Fatal(err)
	}
	foundPypaMAL := false
	for _, item := range malBody.Items {
		if item.ExternalID == "MAL-2026-7003" && item.SourceKey == intel.PyPAKey {
			foundPypaMAL = true
		}
	}
	if !foundPypaMAL || malBody.Summary.TotalMalware != 3 {
		t.Fatalf("kind=malware items=%+v summary=%+v", malBody.Items, malBody.Summary)
	}

	// Export malicious-feed-only bundle (no OSV mirror rows stored).
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	exportBody, _ := json.Marshal(map[string]any{"private_key_pem": keys.PrivateKeyPEM, "malicious_feeds": true})
	exportRec := doJSONRequest(srv, http.MethodPost, "/api/v1/airgap/export", json.RawMessage(exportBody), nil, cookie)
	if exportRec.Code != http.StatusOK {
		t.Fatalf("airgap export = %d: %s", exportRec.Code, exportRec.Body.String())
	}
	bundleBytes := exportRec.Body.Bytes()
	parsed, err := parseAirgapBundle(bundleBytes, keys.PublicKeyPEM)
	if err != nil {
		t.Fatalf("parse exported bundle: %v", err)
	}
	if parsed.Malicious == nil || len(parsed.Malicious.Sources) != 2 {
		t.Fatalf("exported malicious sources = %+v", parsed.Malicious)
	}
	if len(parsed.Malicious.Items[intel.OpenSSFMaliciousKey]) != 2 ||
		len(parsed.Malicious.Items[intel.PyPAKey]) != 1 ||
		parsed.Malicious.Items[intel.PyPAKey][0].ExternalID != "MAL-2026-7003" {
		t.Fatalf("exported malicious items = %+v", parsed.Malicious.Items)
	}
	for _, meta := range parsed.Malicious.Sources {
		if meta.Key == intel.PyPAKey && (!meta.Subset || meta.SubsetSHA256 == "" || meta.UpstreamRevision != "rev-pypa-online") {
			t.Fatalf("pypa subset metadata = %+v", meta)
		}
		if meta.Key == intel.OpenSSFMaliciousKey && meta.Subset {
			t.Fatalf("openssf snapshot unexpectedly subset: %+v", meta)
		}
	}

	// Simulate the air-gapped recipient: clear synced sources/items/matches and
	// import the signed bundle.
	if _, err := st.Pool().Exec(ctx, `DELETE FROM intelligence_items WHERE org_id=$1 AND source_id = ANY($2::uuid[])`, user.OrgID, []uuid.UUID{malSrc.ID, pypaSrc.ID}); err != nil {
		t.Fatal(err)
	}
	for _, src := range []store.IntelligenceSource{malSrc, pypaSrc} {
		if _, err := st.Pool().Exec(ctx, `UPDATE intelligence_sources SET status='idle', item_count=0, raw_sha256='', upstream_revision='' WHERE id=$1`, src.ID); err != nil {
			t.Fatal(err)
		}
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("public_key_pem", keys.PublicKeyPEM); err != nil {
		t.Fatal(err)
	}
	filePart, err := writer.CreateFormFile("bundle", "bundle.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := filePart.Write(bundleBytes); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	importReq := httptest.NewRequest(http.MethodPost, "/api/v1/airgap/import", &body)
	importReq.Header.Set("Content-Type", writer.FormDataContentType())
	importReq.AddCookie(cookie)
	importRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(importRec, importReq)
	if importRec.Code != http.StatusOK {
		t.Fatalf("airgap import = %d: %s", importRec.Code, importRec.Body.String())
	}
	var importResp struct {
		MaliciousFeeds []airgapMaliciousImport `json:"malicious_feeds"`
	}
	if err := json.Unmarshal(importRec.Body.Bytes(), &importResp); err != nil {
		t.Fatal(err)
	}
	if len(importResp.MaliciousFeeds) != 2 {
		t.Fatalf("malicious import results = %+v", importResp.MaliciousFeeds)
	}
	// Full OpenSSF source metadata round-trips exactly; PyPA preserves its
	// license/version and records the subset marker honestly.
	restoredMal, err := st.IntelligenceSourceByKey(ctx, user.OrgID, intel.OpenSSFMaliciousKey)
	if err != nil {
		t.Fatal(err)
	}
	if restoredMal.Status != "succeeded" || restoredMal.ItemCount != 2 || restoredMal.RawSHA256 != strings.Repeat("a", 64) ||
		restoredMal.UpstreamRevision != "2026-12-30T00:00:00Z" || restoredMal.License != "CC-BY-4.0" {
		t.Fatalf("restored openssf source = %+v", restoredMal)
	}
	restoredPypa, err := st.IntelligenceSourceByKey(ctx, user.OrgID, intel.PyPAKey)
	if err != nil {
		t.Fatal(err)
	}
	if restoredPypa.Status != "succeeded" || restoredPypa.NormalizationVersion != 1 || restoredPypa.License == "" ||
		!strings.Contains(restoredPypa.UpstreamRevision, "rev-pypa-online;airgap-malicious-subset") || restoredPypa.ItemCount != 1 {
		t.Fatalf("restored pypa source = %+v", restoredPypa)
	}
	// Matches and finding provenance are rebuilt after offline import.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+reqRecord.ID.String()+"/findings", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("findings after import = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &findingsPage); err != nil {
		t.Fatal(err)
	}
	if feeds, ok := findingsPage.Findings[0].SourceProvenance["malicious_feed"].([]any); !ok || len(feeds) != 1 {
		t.Fatalf("finding provenance after offline import = %#v", findingsPage.Findings[0].SourceProvenance)
	}
	matchesRec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/matches?project_id="+project.ID.String(), nil, nil, cookie)
	if matchesRec.Code != http.StatusOK || !strings.Contains(matchesRec.Body.String(), "MAL-2026-7003") {
		t.Fatalf("matches after offline import = %d: %s", matchesRec.Code, matchesRec.Body.String())
	}
	// Subset import merges into an existing full mirror without deleting its
	// non-malicious rows.
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, restoredPypa.ID, pypaItems); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportMaliciousFeedSource(ctx, user.OrgID, restoredPypa.ID, []store.IntelligenceItemInput{{
		ExternalID: "MAL-2026-7004", Product: "evil-pypi-new", Notes: "malicious",
		Raw: json.RawMessage(`{"id":"MAL-2026-7004"}`), RawSHA256: strings.Repeat("5", 64),
	}}, true, strings.Repeat("f", 64), "rev-pypa-online;airgap-malicious-subset"); err != nil {
		t.Fatalf("subset merge: %v", err)
	}
	var pypaCount int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*)::int FROM intelligence_items WHERE source_id=$1`, restoredPypa.ID).Scan(&pypaCount); err != nil {
		t.Fatal(err)
	}
	if pypaCount != 3 {
		t.Fatalf("subset merge dropped non-malicious rows: count=%d", pypaCount)
	}
	_ = context.Background
}
