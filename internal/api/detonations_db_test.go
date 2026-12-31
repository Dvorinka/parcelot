//go:build dbtest

package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/detonation"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/store"
)

func detonationArchiveForAPITest(t *testing.T) []byte {
	t.Helper()
	manifest := `{"name":"evil-fixture","version":"1.0.0","scripts":{"postinstall":"printf touched > marker.txt"}}`
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	data := []byte(manifest)
	if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func multipartDetonationRequest(t *testing.T, srv *Server, projectID uuid.UUID, archive []byte, fields map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("archive", "package.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(archive); err != nil {
		t.Fatal(err)
	}
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/"+projectID.String()+"/detonations", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)
	return rec
}

func uploadDetonationArtifactForTest(t *testing.T, srv *Server, workerToken string, runID, orgID uuid.UUID, kind scancontract.ArtifactKind, filename, schema string, payload []byte) scancontract.ArtifactRef {
	t.Helper()
	sum := sha256.Sum256(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scan-worker/runs/"+runID.String()+"/artifacts", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+workerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Parcelot-Artifact-Kind", string(kind))
	req.Header.Set("X-Parcelot-Artifact-Key", artifacts.RunKeyPrefix(orgID, runID)+filename)
	req.Header.Set("X-Parcelot-Artifact-SHA256", hex.EncodeToString(sum[:]))
	req.Header.Set("X-Parcelot-Artifact-Size-Bytes", strconv.Itoa(len(payload)))
	if schema != "" {
		req.Header.Set("X-Parcelot-Artifact-Schema", schema)
	}
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload detonation artifact %s = %d: %s", filename, rec.Code, rec.Body.String())
	}
	var out struct {
		Artifact scancontract.ArtifactRef `json:"artifact"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Artifact
}

func TestDetonationQueueSignedOutputAndReportDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-detonation-dbtest-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	project := seedUpdateProjectWithSnapshot(t, st, user, "detonation", false)
	archive := detonationArchiveForAPITest(t)
	archiveSum := sha256.Sum256(archive)
	archiveSHA := hex.EncodeToString(archiveSum[:])

	// Invalid archive and unsupported network policy fail explicitly.
	if rec := multipartDetonationRequest(t, srv, project.ID, []byte("not-an-archive"),
		map[string]string{"ecosystem": "npm", "package_name": "evil-fixture", "package_version": "1.0.0"}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid archive = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := multipartDetonationRequest(t, srv, project.ID, archive,
		map[string]string{"ecosystem": "npm", "package_name": "evil-fixture", "package_version": "1.0.0", "network_policy": "controlled-egress"}, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("controlled-egress without allowlist = %d: %s", rec.Code, rec.Body.String())
	}

	rec := multipartDetonationRequest(t, srv, project.ID, archive, map[string]string{
		"ecosystem": "npm", "package_name": "evil-fixture", "package_version": "1.0.0",
		"network_policy": "none", "idempotency_key": "detonation-dbtest-1",
	}, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST detonation = %d: %s", rec.Code, rec.Body.String())
	}
	var queued struct {
		Detonation  store.Detonation  `json:"detonation"`
		ScanRequest store.ScanRequest `json:"scan_request"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.Detonation.ID == uuid.Nil || queued.Detonation.Status != "queued" ||
		!queued.Detonation.BehavioralEvidence || queued.Detonation.BlockAuthority ||
		queued.ScanRequest.ScanType != string(scancontract.ScanDetonation) ||
		queued.Detonation.ArchiveSHA256 != archiveSHA {
		t.Fatalf("queued detonation=%+v scan_request=%+v", queued.Detonation, queued.ScanRequest)
	}
	var target scancontract.ScanTarget
	var isolation scancontract.IsolationPolicy
	var engine scancontract.EngineSpec
	if err := json.Unmarshal(queued.ScanRequest.Target, &target); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(queued.ScanRequest.Isolation, &isolation); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(queued.ScanRequest.Engine, &engine); err != nil {
		t.Fatal(err)
	}
	if target.Kind != scancontract.TargetPackageArchive || target.Ecosystem != "npm" || target.PackageName != "evil-fixture" ||
		engine.Name != "detonation-probe" || engine.Version != detonation.ProbeVersion ||
		isolation.NetworkPolicy != "none" || isolation.CredentialMode != "none" || isolation.ReadOnlyWorkspace {
		t.Fatalf("target=%+v engine=%+v isolation=%+v", target, engine, isolation)
	}
	if rec := multipartDetonationRequest(t, srv, project.ID, archive, map[string]string{
		"ecosystem": "npm", "package_name": "evil-fixture", "package_version": "1.0.0",
		"idempotency_key": "detonation-dbtest-1",
	}, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate idempotency = %d: %s", rec.Code, rec.Body.String())
	}

	// Registering a detonation worker requires a detonation signing public key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name": "detonation-worker-missing-key", "capabilities": map[string]any{"scan_types": []string{"package-detonation"}},
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("worker without detonation key = %d: %s", rec.Code, rec.Body.String())
	}
	workerRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name": "detonation-worker", "capabilities": map[string]any{
			"scan_types": []string{"package-detonation"}, "detonation_public_key": base64.StdEncoding.EncodeToString(pub),
		},
	}, nil, cookie)
	if workerRec.Code != http.StatusCreated {
		t.Fatalf("register detonation worker = %d: %s", workerRec.Code, workerRec.Body.String())
	}
	var workerResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(workerRec.Body.Bytes(), &workerResp); err != nil {
		t.Fatal(err)
	}
	claimRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/claim", nil, map[string]string{"Authorization": "Bearer " + workerResp.Token})
	if claimRec.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", claimRec.Code, claimRec.Body.String())
	}
	var claimed struct {
		Work *scancontract.WorkEnvelope `json:"work"`
	}
	if err := json.Unmarshal(claimRec.Body.Bytes(), &claimed); err != nil || claimed.Work == nil {
		t.Fatalf("decode claim = %v body=%s", err, claimRec.Body.String())
	}
	work := claimed.Work
	if work.ScanType != scancontract.ScanDetonation || work.Target.Kind != scancontract.TargetPackageArchive {
		t.Fatalf("claimed work = %+v", work)
	}

	report := detonation.Report{
		Schema: detonation.ReportSchema, ProbeVersion: detonation.ProbeVersion,
		Ecosystem: "npm", PackageName: "evil-fixture", PackageVersion: "1.0.0",
		ArchiveSHA256: archiveSHA, PackageRoot: "package",
		Hooks:         []detonation.HookRun{{Name: "postinstall", ScriptSHA256: strings.Repeat("a", 64), ExitCode: 0, DurationMS: 12}},
		ProcessEvents: []detonation.ProcessEvent{{Hook: "postinstall", Executable: "printf", Count: 1}},
		FileEvents:    []detonation.FileEvent{{Hook: "postinstall", Path: "marker.txt", Action: "created", SizeBytes: 7, SHA256: strings.Repeat("b", 64)}},
		NetworkEvents: []detonation.NetworkEvent{}, SyscallTelemetry: detonation.SyscallTelemetry{SeccompMode: "2", NoNewPrivs: true},
		Limits: detonation.DefaultLimits(), NetworkPolicy: "none", AllowedEgress: []string{},
		BehavioralEvidence: true, BlockAuthority: false, BlockAuthorityReason: detonation.BehavioralEvidenceNote,
		Warnings: []string{}, Truncated: false,
	}
	report.Normalize()
	canonical, reportSHA, signature, err := detonation.SignReport(report, priv)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := detonation.BuildNormalized(report, canonical, reportSHA, signature, detonation.SigningKeySHA256(pub))
	if err != nil {
		t.Fatal(err)
	}
	rawBytes := canonical
	normalizedBytes, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	rawRef := uploadDetonationArtifactForTest(t, srv, workerResp.Token, work.ScanRunID, work.OrgID, scancontract.ArtifactRawOutput, "raw/detonation-report.json", detonation.ReportSchema, rawBytes)
	normRef := uploadDetonationArtifactForTest(t, srv, workerResp.Token, work.ScanRunID, work.OrgID, scancontract.ArtifactNormalizedOutput, "normalized/detonation-normalized.json", detonation.OutputSchema, normalizedBytes)
	tampered := append([]byte(nil), normalizedBytes...)
	tampered = bytes.Replace(tampered, []byte("Install hook postinstall"), []byte("Install hook evil-hook"), 1)
	tamperedRef := uploadDetonationArtifactForTest(t, srv, workerResp.Token, work.ScanRunID, work.OrgID, scancontract.ArtifactNormalizedOutput, "normalized/tampered.json", detonation.OutputSchema, tampered)

	baseResult := scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: work.ScanRequestID, ScanRunID: work.ScanRunID, OrgID: work.OrgID,
		InputDigest: work.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: work.Engine.Name, Version: work.Engine.Version, ConfigSHA256: work.Engine.ConfigSHA256},
		StartedAt: time.Now().UTC().Add(-time.Second), FinishedAt: time.Now().UTC(),
		RawOutput: &rawRef,
		Summary: scancontract.ScanSummary{
			PackageCount: len(normalized.Packages), FindingCount: len(normalized.Findings),
			WarningCount: len(normalized.Warnings), Warnings: normalized.Warnings,
		},
	}
	// Tampered normalized output must be rejected with 422 and leave the run active.
	bad := baseResult
	bad.NormalizedOutput = &tamperedRef
	badRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/result", bad, map[string]string{"Authorization": "Bearer " + workerResp.Token})
	if badRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered detonation result = %d: %s", badRec.Code, badRec.Body.String())
	}
	good := baseResult
	good.NormalizedOutput = &normRef
	goodRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-worker/runs/"+work.ScanRunID.String()+"/result", good, map[string]string{"Authorization": "Bearer " + workerResp.Token})
	if goodRec.Code != http.StatusOK {
		t.Fatalf("complete detonation result = %d: %s", goodRec.Code, goodRec.Body.String())
	}

	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/detonations/"+queued.Detonation.ID.String(), nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detonation = %d: %s", rec.Code, rec.Body.String())
	}
	var detail struct {
		Detonation store.Detonation `json:"detonation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Detonation.Status != "succeeded" || detail.Detonation.ReportSHA256 != reportSHA ||
		detail.Detonation.Signature == "" || detail.Detonation.SigningKeySHA256 != detonation.SigningKeySHA256(pub) ||
		!detail.Detonation.BehavioralEvidence || detail.Detonation.BlockAuthority || len(detail.Detonation.Report) == 0 {
		t.Fatalf("completed detonation = %+v", detail.Detonation)
	}
	var storedReport detonation.Report
	if err := json.Unmarshal(detail.Detonation.Report, &storedReport); err != nil || storedReport.Hooks[0].Name != "postinstall" || !storedReport.BehavioralEvidence {
		t.Fatalf("stored report = %+v err=%v", storedReport, err)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/detonations?project_id="+project.ID.String()+"&status=succeeded", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), queued.Detonation.ID.String()) {
		t.Fatalf("GET detonations = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+queued.ScanRequest.ID.String()+"/findings", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detonation findings = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Findings []store.ScanFinding `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Findings) == 0 || page.Findings[0].FindingKind != "package_risk" ||
		page.Findings[0].SourceProvenance["behavioral_evidence"] != true ||
		page.Findings[0].SourceProvenance["block_authority"] != false {
		t.Fatalf("detonation findings = %+v", page.Findings)
	}
}
