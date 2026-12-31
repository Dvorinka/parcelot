package scanworker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
