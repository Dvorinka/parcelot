//go:build dbtest

package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/store"
)

func signedModuleArchiveForTest(t *testing.T) (module.Manifest, []byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := module.Manifest{
		Schema: module.ManifestSchema, ID: "example-fixture-scanner", Version: "1.0.0", Type: module.TypeScanner,
		Entrypoint: "bin/example", Inputs: []string{module.InputFilesystem},
		Capabilities:   module.Capabilities{ReadScope: []string{"input"}},
		ResourceLimits: module.ResourceLimits{MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64, TimeoutSeconds: 300},
		Outputs:        module.Outputs{Schema: module.OutputSchema, Kind: "findings"},
		License:        "MIT", Provenance: module.Provenance{Publisher: "Parcelot"},
	}
	if err := module.Sign(&manifest, priv); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	manifestRaw, _ := json.Marshal(manifest)
	for _, entry := range []struct {
		name string
		data []byte
		mode int64
	}{
		{"manifest.json", manifestRaw, 0o644},
		{"bin/example", []byte("#!/bin/sh\necho '{}'\n"), 0o755},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: entry.mode, Size: int64(len(entry.data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return manifest, out.Bytes(), pub
}

func multipartModuleRequest(t *testing.T, srv *Server, path string, archive []byte, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("archive", "module.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(archive); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)
	return rec
}

func TestModuleInstallListRemoveAndModuleScanDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-module-dbtest-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	manifest, archive, pub := signedModuleArchiveForTest(t)
	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080",
		ModuleTrustedKeys: base64.StdEncoding.EncodeToString(pub),
	}
	srv := New(cfg, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	// Install signed archive.
	rec := multipartModuleRequest(t, srv, "/api/v1/modules", archive, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /modules = %d: %s", rec.Code, rec.Body.String())
	}
	var installed struct {
		Module store.InstalledModule `json:"module"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &installed); err != nil {
		t.Fatal(err)
	}
	if installed.Module.ID.String() == "00000000-0000-0000-0000-000000000000" ||
		installed.Module.ModuleID != manifest.ID || installed.Module.Version != manifest.Version ||
		installed.Module.ArchiveSizeBytes != int64(len(archive)) || installed.Module.SigningKey == "" ||
		installed.Module.Manifest.ID != manifest.ID {
		t.Fatalf("installed module = %+v", installed.Module)
	}
	// Duplicate install is a conflict; tampered signature is rejected.
	if rec := multipartModuleRequest(t, srv, "/api/v1/modules", archive, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate install = %d: %s", rec.Code, rec.Body.String())
	}
	tampered := append([]byte(nil), archive...)
	tampered[len(tampered)/2] ^= 0xff
	if rec := multipartModuleRequest(t, srv, "/api/v1/modules", tampered, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("tampered archive = %d: %s", rec.Code, rec.Body.String())
	}
	// Read list returns the module.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/modules", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), manifest.ID) {
		t.Fatalf("GET /modules = %d: %s", rec.Code, rec.Body.String())
	}

	// Queue a module scan against a seeded project snapshot.
	project := seedUpdateProjectWithSnapshot(t, st, user, "module-scan", false)
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/module-scans", map[string]any{
		"module_id": installed.Module.ID,
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST module-scans = %d: %s", rec.Code, rec.Body.String())
	}
	var queued struct {
		ScanRequest store.ScanRequest `json:"scan_request"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ScanRequest.ID.String() == "00000000-0000-0000-0000-000000000000" || queued.ScanRequest.ScanType != string(scancontract.ScanModule) {
		t.Fatalf("queued scan request = %+v", queued.ScanRequest)
	}
	var isolation scancontract.IsolationPolicy
	var engine scancontract.EngineSpec
	if err := json.Unmarshal(queued.ScanRequest.Isolation, &isolation); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(queued.ScanRequest.Engine, &engine); err != nil {
		t.Fatal(err)
	}
	if isolation.NetworkPolicy != "none" || !isolation.ReadOnlyWorkspace || isolation.CredentialMode != "none" || engine.Name != "module" || engine.ConfigSHA256 != installed.Module.ManifestSHA256 {
		t.Fatalf("scan isolation=%+v engine=%+v", isolation, engine)
	}

	// Register a module-capable worker, claim work and complete the scan with
	// the module's normalized output; findings land through the normal API.
	workerRec := doJSONRequest(srv, http.MethodPost, "/api/v1/scan-workers", map[string]any{
		"name": "module-worker", "capabilities": map[string]any{"scan_types": []string{"module"}},
	}, nil, cookie)
	if workerRec.Code != http.StatusCreated {
		t.Fatalf("register module worker = %d: %s", workerRec.Code, workerRec.Body.String())
	}
	var workerResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(workerRec.Body.Bytes(), &workerResp); err != nil {
		t.Fatal(err)
	}
	completeClaimedScanForTest(t, srv, workerResp.Token,
		[]evidence.NormalizedPackage{{
			Ecosystem: "generic", Name: "example-fixture", Version: "1.0.0", PURL: "pkg:generic/example-fixture@1.0.0",
			SourcePath: "README.md", SourceType: "file", DependencyGroups: []string{},
		}},
		[]evidence.NormalizedFinding{{
			ID: "MOD-EXAMPLE-001", Summary: "Reference module detected the fixture marker in README.md",
			Severity: "MEDIUM", PackagePURL: "pkg:generic/example-fixture@1.0.0",
			PackageName: "example-fixture", PackageVersion: "1.0.0", Ecosystem: "generic",
			SourcePath: "README.md", FindingKind: "package_risk", ReachabilityTier: "dependency",
			RangeEvaluation:  evidence.RangeUnauditedNoEvidence,
			SourceProvenance: map[string]any{"module_id": manifest.ID, "module_version": manifest.Version},
		}},
	)
	// completeClaimedScanForTest claims the queued work and returns only the
	// request id; locate evidence through the module request id.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/scan-requests/"+queued.ScanRequest.ID.String()+"/findings", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET module scan findings = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Findings []store.ScanFinding `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Findings) != 1 || page.Findings[0].VulnerabilityID != "MOD-EXAMPLE-001" ||
		page.Findings[0].FindingKind != "package_risk" || page.Findings[0].SourceProvenance["module_id"] != manifest.ID {
		t.Fatalf("module findings = %+v", page.Findings)
	}

	// Remove module and verify it can no longer be queued.
	rec = doJSONRequest(srv, http.MethodDelete, "/api/v1/modules/"+installed.Module.ID.String(), nil, nil, cookie)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /modules/:id = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/module-scans", map[string]any{
		"module_id": installed.Module.ID,
	}, nil, cookie)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("module scan after remove = %d: %s", rec.Code, rec.Body.String())
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})
}
