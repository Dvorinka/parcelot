package api

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/store"
)

func sampleMirrorRecords() map[string][]store.OSVRecordRow {
	return map[string][]store.OSVRecordRow{
		"npm": {
			{ID: "GHSA-test-0001", Raw: []byte(`{"id":"GHSA-test-0001","modified":"2026-01-02T03:04:05Z","summary":"first","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"versions":["4.17.20"]}]}`)},
			{ID: "GHSA-test-0002", Raw: []byte(`{"id":"GHSA-test-0002","modified":"2026-01-03T03:04:05Z","summary":"second","affected":[{"package":{"ecosystem":"npm","name":"@scope/pkg"},"versions":["1.0.0"]}]}`)},
		},
		"PyPI": {
			{ID: "PYSEC-test-0001", Raw: []byte(`{"id":"PYSEC-test-0001","modified":"2026-01-04T03:04:05Z","summary":"python","affected":[{"package":{"ecosystem":"PyPI","name":"Requests"},"versions":["2.31.0"]}]}`)},
		},
	}
}

func TestAirgapMirrorBundleRoundTripVerification(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw, manifest, err := buildAirgapMirrorBundle(sampleMirrorRecords(), keys.PrivateKeyPEM, 1<<20)
	if err != nil {
		t.Fatalf("buildAirgapMirrorBundle: %v", err)
	}
	if len(raw) == 0 || manifest.KeyID != keys.KeyID || len(manifest.Files) != 2 {
		t.Fatalf("manifest = %+v", manifest)
	}
	paths := []string{}
	for _, f := range manifest.Files {
		paths = append(paths, f.Path)
	}
	if strings.Join(paths, ",") != "osv_mirror/PyPI.jsonl,osv_mirror/npm.jsonl" {
		t.Fatalf("manifest paths = %v", paths)
	}
	if strings.Contains(string(raw), keys.PrivateKeyPEM) || strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("bundle bytes contain private key material")
	}

	parsedManifest, records, err := parseAirgapMirrorBundle(raw, keys.PublicKeyPEM)
	if err != nil {
		t.Fatalf("parseAirgapMirrorBundle: %v", err)
	}
	if parsedManifest.KeyID != keys.KeyID || len(parsedManifest.Files) != 2 {
		t.Fatalf("parsed manifest = %+v", parsedManifest)
	}
	if len(records["npm"]) != 2 || len(records["PyPI"]) != 1 {
		t.Fatalf("records = %+v", records)
	}
	for _, row := range records["npm"] {
		if len(row.Names) == 0 || row.SHA256 == "" || row.Modified.IsZero() {
			t.Fatalf("parsed row missing derived fields: %+v", row)
		}
	}
	if records["PyPI"][0].Names[0] != "requests" {
		t.Fatalf("PyPI normalized names = %v, want requests", records["PyPI"][0].Names)
	}

	// Wrong public key must fail signature verification.
	wrong, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseAirgapMirrorBundle(raw, wrong.PublicKeyPEM); err == nil {
		t.Fatal("bundle verified with wrong public key")
	}

	// Tampered bytes must fail verification.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)/2] ^= 0xff
	if _, _, err := parseAirgapMirrorBundle(tampered, keys.PublicKeyPEM); err == nil {
		t.Fatal("tampered bundle was accepted")
	}

	// Malformed public key rejected with invalid_public_key sentinel.
	if _, _, err := parseAirgapMirrorBundle(raw, "not-a-key"); err == nil || !strings.Contains(err.Error(), "invalid public key") {
		t.Fatalf("bad public key error = %v", err)
	}
}

func TestBuildAirgapBundleRejectsOversizeAndInvalidRows(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := buildAirgapMirrorBundle(sampleMirrorRecords(), keys.PrivateKeyPEM, 100); err == nil {
		t.Fatal("oversize bundle was built")
	}
	bad := map[string][]store.OSVRecordRow{"npm": {{ID: "bad", Raw: []byte(`{not-json`)}}}
	if _, _, err := buildAirgapMirrorBundle(bad, keys.PrivateKeyPEM, 1<<20); err == nil {
		t.Fatal("invalid JSON record was packed")
	}
	if _, _, err := buildAirgapMirrorBundle(sampleMirrorRecords(), "not-a-key", 1<<20); err == nil {
		t.Fatal("invalid private key was accepted")
	}
	if _, _, err := buildAirgapMirrorBundle(map[string][]store.OSVRecordRow{}, keys.PrivateKeyPEM, 1<<20); err == nil {
		t.Fatal("empty bundle was built")
	}
}

func TestParseAirgapBundleRejectsUnsupportedAndInvalidPayloads(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	makeBundle := func(files map[string]string) []byte {
		t.Helper()
		dir := t.TempDir()
		for name, content := range files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(t.TempDir(), "bundle.tar.gz")
		if _, err := airgap.ExportBundle(airgap.ExportOptions{SourceDir: dir, OutputPath: out, PrivateKeyPEM: keys.PrivateKeyPEM}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Unexpected payload file.
	b := makeBundle(map[string]string{"osv_mirror/npm.jsonl": `{"id":"GHSA-x","modified":"2026-01-02T03:04:05Z","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}`, "other.txt": "nope"})
	if _, _, err := parseAirgapMirrorBundle(b, keys.PublicKeyPEM); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unexpected payload error = %v", err)
	}

	// Invalid record JSON line.
	b = makeBundle(map[string]string{"osv_mirror/npm.jsonl": "{bad json}\n"})
	if _, _, err := parseAirgapMirrorBundle(b, keys.PublicKeyPEM); err == nil || !strings.Contains(err.Error(), "invalid air-gap bundle payload") {
		t.Fatalf("invalid record error = %v", err)
	}

	// Record naming no package in the declared ecosystem.
	b = makeBundle(map[string]string{"osv_mirror/npm.jsonl": `{"id":"GHSA-x","modified":"2026-01-02T03:04:05Z","affected":[{"package":{"ecosystem":"PyPI","name":"requests"}}]}` + "\n"})
	if _, _, err := parseAirgapMirrorBundle(b, keys.PublicKeyPEM); err == nil {
		t.Fatal("cross-ecosystem record accepted")
	}

	// Empty payload file rejected.
	b = makeBundle(map[string]string{"osv_mirror/npm.jsonl": "\n"})
	if _, _, err := parseAirgapMirrorBundle(b, keys.PublicKeyPEM); err == nil {
		t.Fatal("empty payload accepted")
	}

	// Unsupported ecosystem name in path rejected.
	b = makeBundle(map[string]string{"osv_mirror/NotAnEcosystem.jsonl": `{}`})
	if _, _, err := parseAirgapMirrorBundle(b, keys.PublicKeyPEM); err == nil {
		t.Fatal("unsupported ecosystem payload accepted")
	}
}

func multipartBody(t *testing.T, publicKey string, bundle []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("public_key_pem", publicKey); err != nil {
		t.Fatal(err)
	}
	if bundle != nil {
		fw, err := w.CreateFormFile("bundle", "bundle.tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(bundle); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, w.FormDataContentType()
}

func TestExportAirgapBundleHandlerValidation(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	s := &Server{Cfg: cfg, Log: zap.NewNop()}

	// Malformed JSON.
	rec := serveHandler(t, s.exportAirgapBundle, http.MethodPost, "/export", []byte("not-json"), "application/json")
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_json" {
		t.Fatalf("malformed JSON: %d %s", rec.Code, rec.Body.String())
	}
	// Missing/invalid private key.
	rec = serveHandler(t, s.exportAirgapBundle, http.MethodPost, "/export", []byte(`{"private_key_pem":""}`), "application/json")
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_private_key" {
		t.Fatalf("missing key: %d %s", rec.Code, rec.Body.String())
	}
	body, _ := json.Marshal(map[string]any{"private_key_pem": "not-a-key", "ecosystems": []string{"npm"}})
	rec = serveHandler(t, s.exportAirgapBundle, http.MethodPost, "/export", body, "application/json")
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_private_key" {
		t.Fatalf("bad key: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid ecosystem.
	body, _ = json.Marshal(map[string]any{"private_key_pem": keys.PrivateKeyPEM, "ecosystems": []string{"bogus"}})
	rec = serveHandler(t, s.exportAirgapBundle, http.MethodPost, "/export", body, "application/json")
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_ecosystems" {
		t.Fatalf("bad ecosystem: %d %s", rec.Code, rec.Body.String())
	}
	// No configured or stored ecosystems returns honest 404 (nil store path).
	body, _ = json.Marshal(map[string]any{"private_key_pem": keys.PrivateKeyPEM})
	rec = serveHandler(t, s.exportAirgapBundle, http.MethodPost, "/export", body, "application/json")
	if rec.Code != http.StatusNotFound || decodeErrorCode(t, rec) != "no_mirror_records" {
		t.Fatalf("no records: %d %s", rec.Code, rec.Body.String())
	}
	// Oversize request body rejected.
	big := strings.Repeat("x", maxAirgapRequestBytes+1)
	rec = serveHandler(t, s.exportAirgapBundle, http.MethodPost, "/export", []byte(big), "application/json")
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body: %d %s", rec.Code, rec.Body.String())
	}
}

func TestImportAirgapBundleHandlerValidation(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := buildAirgapMirrorBundle(sampleMirrorRecords(), keys.PrivateKeyPEM, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Cfg: &config.Config{}, Store: &store.Store{}, Log: zap.NewNop()}

	// Non-multipart request.
	rec := serveHandler(t, s.importAirgapBundle, http.MethodPost, "/import", []byte("x"), "application/json")
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_multipart" {
		t.Fatalf("non-multipart: %d %s", rec.Code, rec.Body.String())
	}

	postMultipart := func(pub string, bundle []byte) *httptest.ResponseRecorder {
		body, ctype := multipartBody(t, pub, bundle)
		return serveHandler(t, s.importAirgapBundle, http.MethodPost, "/import", body.Bytes(), ctype)
	}
	// Invalid public key.
	rec = postMultipart("not-a-key", raw)
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_public_key" {
		t.Fatalf("bad key: %d %s", rec.Code, rec.Body.String())
	}
	// Missing bundle file.
	rec = postMultipart(keys.PublicKeyPEM, nil)
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "missing_bundle" {
		t.Fatalf("missing bundle: %d %s", rec.Code, rec.Body.String())
	}
	// Wrong key signature verification failure.
	rec = postMultipart(wrong.PublicKeyPEM, raw)
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_bundle" {
		t.Fatalf("wrong key: %d %s", rec.Code, rec.Body.String())
	}
	// Tampered bundle.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)/3] ^= 0x55
	rec = postMultipart(keys.PublicKeyPEM, tampered)
	if rec.Code != http.StatusBadRequest || decodeErrorCode(t, rec) != "invalid_bundle" {
		t.Fatalf("tampered: %d %s", rec.Code, rec.Body.String())
	}
}
