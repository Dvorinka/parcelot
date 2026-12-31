package scanworker

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dvorinka/parcelot/internal/detonation"
	"github.com/dvorinka/parcelot/internal/scancontract"
)

// TestSandboxDetonationCapturesBehaviorBlocksEgressAndEnforcesLimit runs the
// real detonation probe inside the bubblewrap sandbox. It proves fixture
// behavior is captured (file changes and shell trace process telemetry),
// undeclared egress is blocked by the no-network policy, the tmpfs disk quota
// stops an oversized write, and the report is explicitly behavioral evidence
// without block authority.
func TestSandboxDetonationCapturesBehaviorBlocksEgressAndEnforcesLimit(t *testing.T) {
	if os.Getenv("PARCELOT_TEST_SANDBOX") != "1" {
		t.Skip("set PARCELOT_TEST_SANDBOX=1 after building parcelot-scan-worker and bin/parcelot-sandbox")
	}
	sandbox, err := filepath.Abs("../../bin/parcelot-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sandbox); err != nil {
		t.Skip("bin/parcelot-sandbox is not built")
	}
	workerBinary := buildScanWorkerBinaryForDetonation(t)
	script := "printf touched > marker.txt && mkdir -p /etc/parcelot-evil || true && curl -sS --max-time 2 https://blocked.invalid/ || true && dd if=/dev/zero of=big.bin bs=1M count=96 >/dev/null 2>&1 || true"
	archive := detonationFixtureArchive(t, script)
	workspace, err := os.MkdirTemp(filepath.Join("..", "..", ".cache"), "detonation-probe-")
	if err != nil {
		t.Fatal(err)
	}
	workspace, _ = filepath.Abs(workspace)
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	if err := os.MkdirAll(filepath.Join(workspace, "input"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "input", "package-archive"), archive, 0o600); err != nil {
		t.Fatal(err)
	}
	policy := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: detonation.NetworkPolicyNone, CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true, ReadOnlyWorkspace: false,
		MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20,
		MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}
	argv := []string{
		workerBinary, "detonation-probe",
		"--input", "/work/input/package-archive",
		"--output", "-",
		"--workdir", "/work/detonate",
		"--ecosystem", "npm", "--package", "evil-fixture", "--version-package", "1.0.0",
		"--network-policy", detonation.NetworkPolicyNone, "--allowed-egress", "",
		"--max-memory-mib", "256", "--max-pids", "64", "--max-cpu-millicores", "1000",
		"--max-disk-mib", "64", "--timeout-seconds", "120",
	}
	result := executeSandboxedProcess(context.Background(), Config{EnginePath: workerBinary, SandboxPath: sandbox}, argv, workspace, "detonation-report.json", 1<<20, policy, "", nil, true)
	if result.ExitCode != 0 || result.Err != nil {
		t.Fatalf("detonation sandbox probe failed exit=%d err=%v stderr=%s", result.ExitCode, result.Err, result.Stderr)
	}
	raw := []byte(result.Stdout)
	if len(raw) == 0 {
		t.Fatalf("detonation probe wrote no report to stdout; stderr=%s", result.Stderr)
	}
	report, err := detonation.ParseReport(raw)
	if err != nil {
		t.Fatalf("parse detonation report: %v", err)
	}
	if !report.BehavioralEvidence || report.BlockAuthority {
		t.Fatalf("behavioral labels wrong: %+v", report)
	}
	if report.SyscallTelemetry.SeccompMode != "2" || !report.SyscallTelemetry.PTraceBlocked ||
		!report.SyscallTelemetry.MountBlocked || !report.SyscallTelemetry.ChrootBlocked || !report.SyscallTelemetry.NoNewPrivs {
		t.Fatalf("syscall telemetry = %+v", report.SyscallTelemetry)
	}
	foundMarker, foundOutside, bigSize := false, false, int64(-1)
	for _, event := range report.FileEvents {
		switch {
		case event.Path == "marker.txt" && event.Action == "created":
			foundMarker = true
		case event.Path == "/etc/parcelot-evil" && event.Action == "outside_workspace_attempt":
			foundOutside = true
		case event.Path == "big.bin" && event.Action == "created":
			bigSize = event.SizeBytes
		}
	}
	if !foundMarker || !foundOutside {
		t.Fatalf("file telemetry missing marker=%v outside=%v events=%+v", foundMarker, foundOutside, report.FileEvents)
	}
	maxDiskBytes := int64(64) * 1024 * 1024
	if bigSize <= 0 || bigSize > maxDiskBytes {
		t.Fatalf("disk quota not enforced: big.bin size=%d max=%d", bigSize, maxDiskBytes)
	}
	foundCurl := false
	for _, event := range report.NetworkEvents {
		if event.Tool == "curl" && event.TargetHost == "blocked.invalid" && event.Blocked &&
			event.PolicyAction == "blocked_by_network_namespace" {
			foundCurl = true
		}
	}
	if !foundCurl {
		t.Fatalf("undeclared egress event missing: %+v", report.NetworkEvents)
	}
	foundProcess := false
	for _, event := range report.ProcessEvents {
		if event.Executable == "curl" || event.Executable == "printf" {
			foundProcess = true
		}
	}
	if !foundProcess {
		t.Fatalf("process telemetry missing: %+v", report.ProcessEvents)
	}
}
