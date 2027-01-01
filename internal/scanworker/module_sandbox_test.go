package scanworker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/malware"
	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/scancontract"
)

// TestSandboxModuleCapabilitiesFailClosed runs a module probe inside the real
// sandbox with no network and a read-only workspace (the policy derived from a
// module manifest that declared no capabilities). Both a workspace write and a
// direct network connection must fail closed.
func TestSandboxModuleCapabilitiesFailClosed(t *testing.T) {
	if os.Getenv("PARCELOT_TEST_SANDBOX") != "1" {
		t.Skip("set PARCELOT_TEST_SANDBOX=1 after building bin/parcelot-sandbox to run the module fail-closed probe")
	}
	sandbox, err := filepath.Abs("../../bin/parcelot-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sandbox); err != nil {
		t.Skip("bin/parcelot-sandbox is not built")
	}
	probe := filepath.Join(t.TempDir(), "moduleprobe")
	build := exec.Command("go", "build", "-o", probe, "./testdata/moduleprobe")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build module probe: %v: %s", err, out)
	}
	workspace, err := os.MkdirTemp(filepath.Join("..", "..", ".cache"), "module-probe-")
	if err != nil {
		t.Fatal(err)
	}
	workspace, _ = filepath.Abs(workspace)
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	if err := os.MkdirAll(filepath.Join(workspace, "input"), 0o700); err != nil {
		t.Fatal(err)
	}
	policy := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "none", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true, ReadOnlyWorkspace: true,
		MaxOutputBytes: 1 << 20, MaxArtifactBytes: 1 << 20,
		MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}
	result := executeSandboxedProcess(context.Background(), Config{EnginePath: probe, SandboxPath: sandbox}, []string{"moduleprobe"}, workspace, "", 1<<20, policy, "", nil, false)
	if result.ExitCode != 3 {
		t.Fatalf("module probe exit = %d, want 3 (both write and network blocked): stdout=%s stderr=%s err=%v", result.ExitCode, result.Stdout, result.Stderr, result.Err)
	}
}

// TestSandboxOptionalEngineSARIFAdapter builds modules/sarif-adapter and runs
// it inside the real sandbox with no network and a read-only workspace against
// the six-driver SARIF fixture, asserting normalized provenance via ParseOutput.
func TestSandboxOptionalEngineSARIFAdapter(t *testing.T) {
	if os.Getenv("PARCELOT_TEST_SANDBOX") != "1" {
		t.Skip("set PARCELOT_TEST_SANDBOX=1 after building bin/parcelot-sandbox to run the SARIF module sandbox proof")
	}
	sandbox, err := filepath.Abs("../../bin/parcelot-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sandbox); err != nil {
		t.Fatalf("bin/parcelot-sandbox is not built: %v", err)
	}
	adapterBin := filepath.Join(t.TempDir(), "sarif-adapter")
	build := exec.Command("go", "build", "-o", adapterBin, "../../modules/sarif-adapter")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build sarif-adapter: %v: %s", err, out)
	}
	workspace, err := os.MkdirTemp(filepath.Join("..", "..", ".cache"), "sarif-module-")
	if err != nil {
		t.Fatal(err)
	}
	workspace, _ = filepath.Abs(workspace)
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	inputDir := filepath.Join(workspace, "input")
	if err := os.MkdirAll(inputDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("..", "ingest", "testdata", "multi-engine.sarif"))
	if err != nil {
		t.Fatalf("read multi-engine fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inputDir, "multi-engine.sarif"), fixture, 0o600); err != nil {
		t.Fatalf("write fixture into sandbox input: %v", err)
	}
	policy := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "none", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true, ReadOnlyWorkspace: true,
		MaxOutputBytes: 4 << 20, MaxArtifactBytes: 4 << 20,
		MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}
	result := executeSandboxedProcess(context.Background(), Config{EnginePath: adapterBin, SandboxPath: sandbox}, []string{"sarif-adapter", "/work/input"}, workspace, "", 4<<20, policy, "", nil, false)
	if result.ExitCode != 0 || result.Err != nil {
		t.Fatalf("sarif-adapter failed: exit=%d err=%v stderr=%s", result.ExitCode, result.Err, result.Stderr)
	}
	manifest := module.Manifest{ID: "sarif-adapter", Version: "1.0.0", Type: module.TypeScanner}
	norm, err := module.ParseOutput([]byte(result.Stdout), manifest, "0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatalf("module.ParseOutput: %v\nstdout=%s", err, result.Stdout)
	}
	if len(norm.Findings) != 6 {
		t.Fatalf("normalized findings = %d, want 6", len(norm.Findings))
	}
	engines := map[string]bool{}
	for _, f := range norm.Findings {
		name, _ := f.SourceProvenance["engine_name"].(string)
		engines[name] = true
		if f.SourceProvenance["module_id"] != "sarif-adapter" {
			t.Fatalf("missing module_id provenance on finding %+v", f)
		}
	}
	for _, want := range []string{"Semgrep OSS", "Gitleaks", "Checkov", "ZAP", "Trivy", "Grype"} {
		if !engines[want] {
			t.Fatalf("missing driver %q from sandboxed output", want)
		}
	}
}

// TestSandboxMalwareScanIsolation runs parcelot-scan-worker malware-probe inside
// the real bubblewrap sandbox with no network and a read-only workspace against
// both an EICAR/YARA dirty fixture and a clean fixture.
func TestSandboxMalwareScanIsolation(t *testing.T) {
	if os.Getenv("PARCELOT_TEST_SANDBOX") != "1" {
		t.Skip("set PARCELOT_TEST_SANDBOX=1 after building bin/parcelot-sandbox to run malware sandbox proof")
	}
	sandbox, err := filepath.Abs("../../bin/parcelot-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	workerBin := filepath.Join(t.TempDir(), "parcelot-scan-worker")
	build := exec.Command("go", "build", "-o", workerBin, "../../cmd/parcelot-scan-worker")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build scan worker: %v: %s", err, out)
	}
	policy := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "none", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true, ReadOnlyWorkspace: true,
		MaxOutputBytes: 4 << 20, MaxArtifactBytes: 4 << 20,
		MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}

	// Dirty fixture with benign EICAR marker + YARA rule.
	dirtyWS, err := os.MkdirTemp(filepath.Join("..", "..", ".cache"), "malware-dirty-")
	if err != nil {
		t.Fatal(err)
	}
	dirtyWS, _ = filepath.Abs(dirtyWS)
	t.Cleanup(func() { _ = os.RemoveAll(dirtyWS) })
	dirtyIn := filepath.Join(dirtyWS, "input")
	if err := os.MkdirAll(dirtyIn, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyIn, "eicar.txt"), []byte(malware.EICARTestString()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyIn, "marker.txt"), []byte("PARCELOT_BENIGN_YARA_HIT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyIn, "fixture.yar"), []byte("rule BenignHit {\n\tmeta:\n\t\tid = \"YARA-FIX-1\"\n\t\tseverity = \"MEDIUM\"\n\tstrings:\n\t\t$a = \"PARCELOT_BENIGN_YARA_HIT\"\n\tcondition:\n\t\t$a\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resDirty := executeSandboxedProcess(context.Background(), Config{EnginePath: workerBin, SandboxPath: sandbox},
		[]string{"parcelot-scan-worker", "malware-probe", "--input", "/work/input", "--rules", "/work/input/fixture.yar", "--rule-version", "sandbox-1"},
		dirtyWS, "", 4<<20, policy, "", nil, false)
	if resDirty.ExitCode != 0 || resDirty.Err != nil {
		t.Fatalf("dirty malware probe failed: exit=%d err=%v stderr=%s", resDirty.ExitCode, resDirty.Err, resDirty.Stderr)
	}
	if !strings.Contains(resDirty.Stdout, "PARCELOT-MALWARE-EICAR") || !strings.Contains(resDirty.Stdout, "YARA-FIX-1") || !strings.Contains(resDirty.Stdout, "sandbox-1") {
		t.Fatalf("expected EICAR + YARA hits in sandbox stdout, got:\n%s", resDirty.Stdout)
	}

	// Clean fixture yields zero findings.
	cleanWS, err := os.MkdirTemp(filepath.Join("..", "..", ".cache"), "malware-clean-")
	if err != nil {
		t.Fatal(err)
	}
	cleanWS, _ = filepath.Abs(cleanWS)
	t.Cleanup(func() { _ = os.RemoveAll(cleanWS) })
	cleanIn := filepath.Join(cleanWS, "input")
	if err := os.MkdirAll(cleanIn, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanIn, "hello.txt"), []byte("clean content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resClean := executeSandboxedProcess(context.Background(), Config{EnginePath: workerBin, SandboxPath: sandbox},
		[]string{"parcelot-scan-worker", "malware-probe", "--input", "/work/input"},
		cleanWS, "", 4<<20, policy, "", nil, false)
	if resClean.ExitCode != 0 || resClean.Err != nil {
		t.Fatalf("clean malware probe failed: exit=%d err=%v stderr=%s", resClean.ExitCode, resClean.Err, resClean.Stderr)
	}
	if !strings.Contains(resClean.Stdout, `"findings": []`) {
		t.Fatalf("expected zero findings on clean fixture, got:\n%s", resClean.Stdout)
	}
}
