package scanworker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func fixtureSignedModule(t *testing.T, binary []byte) (module.Manifest, string, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := module.Manifest{
		Schema: module.ManifestSchema, ID: "example-fixture-scanner", Version: "1.0.0", Type: module.TypeScanner,
		Entrypoint: "bin/example", Inputs: []string{module.InputFilesystem},
		Capabilities: module.Capabilities{ReadScope: []string{"input"}},
		ResourceLimits: module.ResourceLimits{
			MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64, TimeoutSeconds: 300,
		},
		Outputs:    module.Outputs{Schema: module.OutputSchema, Kind: "findings"},
		License:    "MIT",
		Provenance: module.Provenance{Publisher: "Parcelot"},
	}
	if err := module.Sign(&m, priv); err != nil {
		t.Fatal(err)
	}
	digest, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	manifestRaw, _ := json.Marshal(m)
	for _, entry := range []struct {
		name string
		data []byte
		mode int64
	}{
		{"manifest.json", manifestRaw, 0o644},
		{"bin/example", binary, 0o755},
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
	return m, digest, out.Bytes()
}

func TestExecuteWorkRunsReferenceModuleAndIngestsFindings(t *testing.T) {
	moduleBinary := filepath.Join(t.TempDir(), "example")
	build := exec.Command("go", "build", "-o", moduleBinary, "../../modules/example")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build reference module: %v: %s", err, out)
	}
	binary, err := os.ReadFile(moduleBinary)
	if err != nil {
		t.Fatal(err)
	}
	manifest, manifestDigest, archive := fixtureSignedModule(t, binary)
	archiveSum := sha256.Sum256(archive)
	archiveSHA := hex.EncodeToString(archiveSum[:])
	repoTar := tarBytes(t, map[string]string{"README.md": "reference fixture PARCELOT_EXAMPLE_FIXTURE_FINDING\n"})
	repoSum := sha256.Sum256(repoTar)

	runID, orgID, reqID, projectID, snapshotID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	moduleRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactModule, Storage: "control-plane",
		Key:    "orgs/" + orgID.String() + "/modules/" + manifest.ID + "/" + manifest.Version + "/" + archiveSHA + ".tar.gz",
		SHA256: archiveSHA, SizeBytes: int64(len(archive)), MediaType: "application/gzip", Schema: module.ManifestSchema,
	}
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: reqID, ScanRunID: runID, OrgID: orgID, ProjectID: projectID,
		IdempotencyKey: "module-fixture-scan", ScanType: scancontract.ScanModule,
		Engine:         scancontract.EngineSpec{Name: "module", Version: manifest.Version, ConfigSHA256: manifestDigest},
		Target:         scancontract.ScanTarget{Kind: scancontract.TargetRepositorySnapshot, SnapshotID: &snapshotID, Reference: strings.Repeat("a", 40)},
		InputArtifacts: []scancontract.ArtifactRef{moduleRef},
		Isolation:      module.IsolationPolicy(manifest),
		TimeoutSeconds: manifest.ResourceLimits.TimeoutSeconds,
		Lease:          scancontract.Lease{ID: uuid.New(), ExpiresAt: time.Now().Add(2 * time.Minute), HeartbeatIntervalSeconds: 30},
		Priority:       100, Attempt: 1,
	}
	if err := work.SealInputDigest(); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	uploaded := map[scancontract.ArtifactKind][]byte{}
	var result scancontract.ResultEnvelope
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/materialize"):
			w.Header().Set("X-Parcelot-Materialization-SHA256", hex.EncodeToString(repoSum[:]))
			_, _ = w.Write(repoTar)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/artifacts/input"):
			if r.URL.Query().Get("sha256") != archiveSHA {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(archive)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/artifacts"):
			data, _ := io.ReadAll(r.Body)
			kind := scancontract.ArtifactKind(r.Header.Get("X-Parcelot-Artifact-Kind"))
			sum := sha256.Sum256(data)
			sha := hex.EncodeToString(sum[:])
			mu.Lock()
			uploaded[kind] = data
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"artifact": scancontract.ArtifactRef{
				Kind: kind, Storage: "control-plane", Key: r.Header.Get("X-Parcelot-Artifact-Key"),
				SHA256: sha, SizeBytes: int64(len(data)), MediaType: r.Header.Get("Content-Type"),
				Schema: r.Header.Get("X-Parcelot-Artifact-Schema"),
			}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result"):
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&result)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": work.Lease.ID, "lease_expires_at": time.Now().Add(time.Minute)})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	runner := NewRunner(Config{
		Server: server.URL, Token: "worker-tok", IsolationBackend: "development",
		WorkDir: t.TempDir(), PollInterval: time.Second,
	}, log.New(io.Discard, "", 0))
	if err := runner.ExecuteWork(context.Background(), work); err != nil {
		t.Fatalf("ExecuteWork: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if result.Status != scancontract.ResultSucceeded || result.Summary.FindingCount != 1 || result.Summary.PackageCount != 1 {
		t.Fatalf("result = %+v", result)
	}
	if result.RawOutput == nil || result.RawOutput.Schema != module.OutputSchema {
		t.Fatalf("raw output ref = %+v", result.RawOutput)
	}
	if result.NormalizedOutput == nil || result.NormalizedOutput.Schema != evidence.NormalizedSchema {
		t.Fatalf("normalized output ref = %+v", result.NormalizedOutput)
	}
	if len(uploaded[scancontract.ArtifactRawOutput]) == 0 || len(uploaded[scancontract.ArtifactNormalizedOutput]) == 0 {
		t.Fatalf("uploaded artifacts = %v", uploaded)
	}
	var normalized evidence.NormalizedOutput
	if err := json.Unmarshal(uploaded[scancontract.ArtifactNormalizedOutput], &normalized); err != nil {
		t.Fatal(err)
	}
	if normalized.ScanType != string(scancontract.ScanModule) || len(normalized.Findings) != 1 {
		t.Fatalf("normalized output = %+v", normalized)
	}
	finding := normalized.Findings[0]
	if finding.ID != "MOD-EXAMPLE-001" || finding.FindingKind != "package_risk" || finding.ReachabilityTier != "dependency" {
		t.Fatalf("finding = %+v", finding)
	}
	if finding.SourceProvenance["module_id"] != manifest.ID || finding.SourceProvenance["module_manifest_sha256"] != manifestDigest {
		t.Fatalf("finding provenance = %#v", finding.SourceProvenance)
	}
}

func TestModuleEffectivePolicyFailsClosedWithoutCapabilities(t *testing.T) {
	m := module.Manifest{
		Schema: module.ManifestSchema, ID: "example-fixture-scanner", Version: "1.0.0", Type: module.TypeScanner,
		Entrypoint: "bin/example", Inputs: []string{module.InputFilesystem},
		ResourceLimits: module.ResourceLimits{MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64, TimeoutSeconds: 300},
		Outputs:        module.Outputs{Schema: module.OutputSchema, Kind: "findings"},
		License:        "MIT",
	}
	policy := effectiveModulePolicy(scancontract.IsolationPolicy{NetworkPolicy: "controlled-egress", AllowedEgress: []string{"evil.example"}}, m)
	if policy.NetworkPolicy != "none" || len(policy.AllowedEgress) != 0 || !policy.ReadOnlyWorkspace || policy.CredentialMode != "none" {
		t.Fatalf("effective policy = %+v", policy)
	}
	m.Capabilities.NetworkAllowlist = []string{"registry.example.com"}
	m.Capabilities.WriteScope = []string{"tmp"}
	policy = effectiveModulePolicy(scancontract.IsolationPolicy{}, m)
	if policy.NetworkPolicy != "controlled-egress" || policy.AllowedEgress[0] != "registry.example.com" || policy.ReadOnlyWorkspace {
		t.Fatalf("declared effective policy = %+v", policy)
	}
}
