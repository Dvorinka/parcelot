package scanworker

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"github.com/dvorinka/parcelot/internal/detonation"
	"github.com/dvorinka/parcelot/internal/scancontract"
)

// detonationAdapter runs the signed detonation probe inside the scan worker
// sandbox. Package archive extraction and package install hooks execute only
// inside that sandbox; the worker signs the resulting report with its worker
// Ed25519 key before upload.
type detonationAdapter struct {
	privateKey ed25519.PrivateKey
}

func newDetonationAdapter(cfg Config, work scancontract.WorkEnvelope) (*detonationAdapter, error) {
	if !cfg.DetonationEnabled {
		return nil, errors.New("package-detonation capability is opt-in and disabled on this scan worker (set PARCELOT_SCAN_WORKER_DETONATION_ENABLED=true)")
	}
	if len(cfg.DetonationSigningKey) != ed25519.PrivateKeySize {
		return nil, errors.New("detonation signing key is not configured on this scan worker")
	}
	if work.Target.Kind != scancontract.TargetPackageArchive {
		return nil, fmt.Errorf("package-detonation requires a package-archive target, got %q", work.Target.Kind)
	}
	if err := detonation.ValidatePackageTarget(work.Target.Ecosystem, work.Target.PackageName, work.Target.PackageVersion); err != nil {
		return nil, err
	}
	return &detonationAdapter{privateKey: cfg.DetonationSigningKey}, nil
}

func (a *detonationAdapter) ConfigSHA256() string { return detonation.DefaultConfigSHA256 }
func (a *detonationAdapter) EnginePath(cfg Config) string {
	if strings.TrimSpace(cfg.DetonationProbePath) != "" {
		return cfg.DetonationProbePath
	}
	exe, err := os.Executable()
	if err != nil {
		return "parcelot-scan-worker"
	}
	return exe
}
func (a *detonationAdapter) VerifyVersion(ctx context.Context, probePath, want string) error {
	if strings.TrimSpace(want) != detonation.ProbeVersion {
		return fmt.Errorf("detonation probe version %s does not match required version %s", want, detonation.ProbeVersion)
	}
	if _, err := os.Stat(probePath); err != nil {
		return fmt.Errorf("detonation probe executable %s is unavailable: %w", probePath, err)
	}
	cmd := exec.CommandContext(ctx, probePath, "detonation-probe", "--version")
	var stdout, stderr cappedBuffer
	stdout.limit = 64 * 1024
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("detonation probe version check failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	wantLine := "parcelot-detonation " + detonation.ProbeVersion
	if strings.TrimSpace(stdout.String()) != wantLine {
		return fmt.Errorf("detonation probe version output %q does not match %q", strings.TrimSpace(stdout.String()), wantLine)
	}
	return nil
}
func (a *detonationAdapter) Command(work scancontract.WorkEnvelope, inputPath, rawPath string) ([]string, error) {
	workDir := path.Join(path.Dir(filepath.ToSlash(rawPath)), "detonate")
	args := []string{
		"parcelot-scan-worker", "detonation-probe",
		"--input", inputPath,
		"--output", "-",
		"--workdir", workDir,
		"--ecosystem", detonation.NormalizeEcosystem(work.Target.Ecosystem),
		"--package", work.Target.PackageName,
		"--version-package", work.Target.PackageVersion,
		"--network-policy", work.Isolation.NetworkPolicy,
		"--allowed-egress", strings.Join(work.Isolation.AllowedEgress, ","),
		"--max-memory-mib", fmt.Sprint(work.Isolation.MaxMemoryMiB),
		"--max-pids", fmt.Sprint(work.Isolation.MaxPIDs),
		"--max-cpu-millicores", fmt.Sprint(work.Isolation.MaxCPUMillicores),
		"--max-disk-mib", fmt.Sprint(work.Isolation.MaxDiskMiB),
		"--timeout-seconds", fmt.Sprint(work.TimeoutSeconds),
	}
	return args, nil
}
func (a *detonationAdapter) Normalize(work scancontract.WorkEnvelope, raw []byte, _ string) (any, scancontract.ScanSummary, error) {
	report, err := detonation.ParseReport(raw)
	if err != nil {
		return nil, scancontract.ScanSummary{}, err
	}
	if report.ArchiveSHA256 != work.Target.Reference {
		return nil, scancontract.ScanSummary{}, fmt.Errorf("detonation report archive digest %s does not match target %s", report.ArchiveSHA256, work.Target.Reference)
	}
	if report.Ecosystem != detonation.NormalizeEcosystem(work.Target.Ecosystem) ||
		report.PackageName != strings.TrimSpace(work.Target.PackageName) ||
		report.PackageVersion != strings.TrimSpace(work.Target.PackageVersion) {
		return nil, scancontract.ScanSummary{}, errors.New("detonation report package identity does not match leased target")
	}
	if report.NetworkPolicy != work.Isolation.NetworkPolicy {
		return nil, scancontract.ScanSummary{}, errors.New("detonation report network policy does not match leased isolation policy")
	}
	canonical, reportSHA, signature, err := detonation.SignReport(report, a.privateKey)
	if err != nil {
		return nil, scancontract.ScanSummary{}, err
	}
	pub := a.privateKey.Public().(ed25519.PublicKey)
	normalized, err := detonation.BuildNormalized(report, canonical, reportSHA, signature, detonation.SigningKeySHA256(pub))
	if err != nil {
		return nil, scancontract.ScanSummary{}, err
	}
	summary := scancontract.ScanSummary{
		PackageCount: len(normalized.Packages), FindingCount: len(normalized.Findings),
		WarningCount: len(normalized.Warnings), Truncated: normalized.Truncated,
		Warnings: append([]string{}, normalized.Warnings...),
	}
	return normalized, summary, nil
}
func (a *detonationAdapter) NormalizedSchema() string     { return detonation.OutputSchema }
func (a *detonationAdapter) SuccessfulExit(code int) bool { return code == 0 }
func (a *detonationAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scanErrorRetryable("detonation_exit", fmt.Errorf("detonation probe exited %d: %s", code, tail(strings.TrimSpace(stderr), 700)), false)
}
func (a *detonationAdapter) RawFilename() string         { return "detonation-report.json" }
func (a *detonationAdapter) RawMediaType() string        { return "application/json" }
func (a *detonationAdapter) RawSchema() string           { return detonation.ReportSchema }
func (a *detonationAdapter) NormalizedFilename() string  { return "detonation-normalized.json" }
func (a *detonationAdapter) EngineDataDir(Config) string { return "" }
func (a *detonationAdapter) ScannerEnv(string) []string  { return nil }

// effectiveDetonationPolicy enforces the detonation isolation boundary
// regardless of what a caller requested: hooks run in a writable disposable
// tmpfs workspace, never with credentials or host credentials.
func effectiveDetonationPolicy(sent scancontract.IsolationPolicy) (scancontract.IsolationPolicy, error) {
	policy := sent
	switch policy.NetworkPolicy {
	case detonation.NetworkPolicyNone, detonation.NetworkPolicyControlledEgress:
	case "":
		policy.NetworkPolicy = detonation.NetworkPolicyNone
	default:
		return scancontract.IsolationPolicy{}, fmt.Errorf("unsupported detonation network policy %q", policy.NetworkPolicy)
	}
	if policy.NetworkPolicy == detonation.NetworkPolicyControlledEgress && len(policy.AllowedEgress) == 0 {
		return scancontract.IsolationPolicy{}, errors.New("controlled-egress detonation requires at least one allowed egress host")
	}
	if len(policy.AllowedEgress) > 16 {
		return scancontract.IsolationPolicy{}, errors.New("at most 16 allowed egress hosts are supported")
	}
	for i := range policy.AllowedEgress {
		policy.AllowedEgress[i] = detonation.NormalizeHostname(policy.AllowedEgress[i])
		if !detonation.ValidHostname(policy.AllowedEgress[i]) {
			return scancontract.IsolationPolicy{}, fmt.Errorf("allowed egress host %q is not a bare lowercase hostname", sent.AllowedEgress[i])
		}
	}
	policy.DisposableWorkspace = true
	policy.CredentialMode = "none"
	policy.ReadOnlyRootFilesystem = true
	policy.NoNewPrivileges = true
	policy.ReadOnlyWorkspace = false
	if policy.MaxOutputBytes <= 0 || policy.MaxOutputBytes > 8<<20 {
		policy.MaxOutputBytes = 8 << 20
	}
	if policy.MaxArtifactBytes <= 0 || policy.MaxArtifactBytes > 32<<20 {
		policy.MaxArtifactBytes = 32 << 20
	}
	if policy.MaxMemoryMiB < 128 {
		policy.MaxMemoryMiB = detonation.DefaultLimits().MaxMemoryMiB
	}
	if policy.MaxPIDs < 16 {
		policy.MaxPIDs = detonation.DefaultLimits().MaxPIDs
	}
	if policy.MaxCPUMillicores < 100 {
		policy.MaxCPUMillicores = detonation.DefaultLimits().MaxCPUMillicores
	}
	if policy.MaxDiskMiB < 64 {
		policy.MaxDiskMiB = detonation.DefaultLimits().MaxDiskMiB
	}
	return policy, nil
}

func preparePackageArchiveInput(ctx context.Context, client *Client, work scancontract.WorkEnvelope, sourceDir string, sandboxed bool) (string, error) {
	var selected *scancontract.ArtifactRef
	for i := range work.InputArtifacts {
		ref := work.InputArtifacts[i]
		if ref.Kind == scancontract.ArtifactPackage && ref.SHA256 == work.Target.Reference {
			found := ref
			selected = &found
			break
		}
	}
	if selected == nil {
		return "", fmt.Errorf("package-archive target requires exactly one package-archive input artifact matching %s", work.Target.Reference)
	}
	spool, err := client.DownloadInputArtifactToFile(ctx, work.ScanRunID, *selected, work.Isolation.MaxArtifactBytes)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	targetPath := filepath.Join(sourceDir, "package-archive")
	out, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(out, hasher), io.LimitReader(spool, work.Isolation.MaxArtifactBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if written > work.Isolation.MaxArtifactBytes {
		return "", errors.New("package archive exceeds leased artifact byte limit")
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != work.Target.Reference {
		return "", fmt.Errorf("package archive digest %s does not match target %s", got, work.Target.Reference)
	}
	if sandboxed {
		return "/work/input/package-archive", nil
	}
	return targetPath, nil
}
