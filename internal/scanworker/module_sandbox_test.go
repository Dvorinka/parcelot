package scanworker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
