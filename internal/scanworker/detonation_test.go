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

	"github.com/dvorinka/parcelot/internal/detonation"
	"github.com/dvorinka/parcelot/internal/scancontract"
)

func buildScanWorkerBinaryForDetonation(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "parcelot-scan-worker")
	build := exec.Command("go", "build", "-o", binary, "../../cmd/parcelot-scan-worker")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build scan worker: %v: %s", err, out)
	}
	return binary
}

func detonationFixtureArchive(t *testing.T, script string) []byte {
	t.Helper()
	manifest := map[string]string{
		"package/package.json": `{"name":"evil-fixture","version":"1.0.0","scripts":{"postinstall":` + mustJSONString(script) + `}}`,
	}
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for name, content := range manifest {
		data := []byte(content)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func mustJSONString(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

func detonationPolicyForTest() scancontract.IsolationPolicy {
	limits := detonation.DefaultLimits()
	return scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: detonation.NetworkPolicyNone, CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: 8 << 20, MaxArtifactBytes: 32 << 20,
		MaxMemoryMiB: limits.MaxMemoryMiB, MaxPIDs: limits.MaxPIDs,
		MaxCPUMillicores: limits.MaxCPUMillicores, MaxDiskMiB: limits.MaxDiskMiB,
	}
}

func TestEffectiveDetonationPolicyForcesSafeBoundary(t *testing.T) {
	policy, err := effectiveDetonationPolicy(scancontract.IsolationPolicy{
		NetworkPolicy: "controlled-egress", AllowedEgress: []string{"Registry.Example.com."},
		CredentialMode: "brokered-read-only", ReadOnlyWorkspace: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if policy.CredentialMode != "none" || policy.ReadOnlyWorkspace || !policy.ReadOnlyRootFilesystem || !policy.NoNewPrivileges ||
		policy.NetworkPolicy != "controlled-egress" || len(policy.AllowedEgress) != 1 || policy.AllowedEgress[0] != "registry.example.com" {
		t.Fatalf("effective detonation policy = %+v", policy)
	}
	if _, err := effectiveDetonationPolicy(scancontract.IsolationPolicy{NetworkPolicy: "open"}); err == nil {
		t.Fatal("unsupported detonation network policy accepted")
	}
	if _, err := effectiveDetonationPolicy(scancontract.IsolationPolicy{NetworkPolicy: "controlled-egress"}); err == nil {
		t.Fatal("controlled-egress without allowlist accepted")
	}
}

func TestDetonationCapabilityIsOptIn(t *testing.T) {
	work := scancontract.WorkEnvelope{
		ScanType: scancontract.ScanDetonation,
		Engine:   scancontract.EngineSpec{Name: "detonation-probe", Version: detonation.ProbeVersion, ConfigSHA256: detonation.DefaultConfigSHA256},
		Target:   scancontract.ScanTarget{Kind: scancontract.TargetPackageArchive, Ecosystem: "npm", PackageName: "evil-fixture", PackageVersion: "1.0.0"},
	}
	if _, err := adapterFor(Config{}, work); err == nil || !strings.Contains(err.Error(), "opt-in") {
		t.Fatalf("disabled detonation adapter error = %v", err)
	}
}

func TestExecuteWorkRunsDetonationAndSignsOutput(t *testing.T) {
	workerBinary := buildScanWorkerBinaryForDetonation(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	archive := detonationFixtureArchive(t, "printf touched > marker.txt && mkdir -p /etc/parcelot-evil || true")
	archiveSum := sha256.Sum256(archive)
	archiveSHA := hex.EncodeToString(archiveSum[:])

	runID, orgID, reqID, projectID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	archiveRef := scancontract.ArtifactRef{
		Kind: scancontract.ArtifactPackage, Storage: "control-plane",
		Key:    "orgs/" + orgID.String() + "/detonations/packages/" + archiveSHA + ".tar.gz",
		SHA256: archiveSHA, SizeBytes: int64(len(archive)), MediaType: "application/gzip", Schema: "package-archive",
	}
	work := scancontract.WorkEnvelope{
		Contract: scancontract.Version, ScanRequestID: reqID, ScanRunID: runID, OrgID: orgID, ProjectID: projectID,
		IdempotencyKey: "detonation-fixture-scan", ScanType: scancontract.ScanDetonation,
		Engine: scancontract.EngineSpec{Name: "detonation-probe", Version: detonation.ProbeVersion, ConfigSHA256: detonation.DefaultConfigSHA256},
		Target: scancontract.ScanTarget{
			Kind: scancontract.TargetPackageArchive, Reference: archiveSHA,
			Ecosystem: "npm", PackageName: "evil-fixture", PackageVersion: "1.0.0",
		},
		InputArtifacts: []scancontract.ArtifactRef{archiveRef},
		Isolation:      detonationPolicyForTest(),
		TimeoutSeconds: 120,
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
		DetonationEnabled: true, DetonationSigningKey: priv, DetonationProbePath: workerBinary,
	}, log.New(io.Discard, "", 0))
	if err := runner.ExecuteWork(context.Background(), work); err != nil {
		t.Fatalf("ExecuteWork: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if result.Status != scancontract.ResultSucceeded || result.Summary.PackageCount != 1 || result.Summary.FindingCount < 1 {
		t.Fatalf("result = %+v", result)
	}
	if result.RawOutput == nil || result.RawOutput.Schema != detonation.ReportSchema {
		t.Fatalf("raw output ref = %+v", result.RawOutput)
	}
	normalizedBytes := uploaded[scancontract.ArtifactNormalizedOutput]
	if len(normalizedBytes) == 0 {
		t.Fatal("normalized output was not uploaded")
	}
	normalized, report, err := detonation.ParseNormalized(normalizedBytes, pub)
	if err != nil {
		t.Fatalf("signed normalized output did not verify: %v", err)
	}
	if report.PackageName != "evil-fixture" || len(report.Hooks) != 1 || report.Hooks[0].Name != "postinstall" {
		t.Fatalf("report = %+v", report)
	}
	if !report.BehavioralEvidence || report.BlockAuthority {
		t.Fatalf("report behavior labels = %+v", report)
	}
	if len(normalized.Findings) == 0 {
		t.Fatal("expected behavioral findings")
	}
	for _, finding := range normalized.Findings {
		if finding.FindingKind != "package_risk" ||
			finding.SourceProvenance["behavioral_evidence"] != true ||
			finding.SourceProvenance["block_authority"] != false {
			t.Fatalf("behavioral labels missing on finding: %+v", finding.SourceProvenance)
		}
	}
	var rawReport map[string]any
	if err := json.Unmarshal(uploaded[scancontract.ArtifactRawOutput], &rawReport); err != nil {
		t.Fatal(err)
	}
	if rawReport["schema"] != detonation.ReportSchema {
		t.Fatalf("raw report schema = %v", rawReport["schema"])
	}
}
