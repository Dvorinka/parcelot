package scanworker

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dvorinka/parcelot/internal/module"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

// moduleAdapter executes one signed, digest-pinned module archive inside the
// existing scan-worker sandbox boundary. The module writes parcelot.module.output.v1
// JSON to stdout and never runs in parcelot-api.
type moduleAdapter struct {
	manifest       module.Manifest
	manifestDigest string
	binaryPath     string
}

func (a *moduleAdapter) ConfigSHA256() string { return a.manifestDigest }
func (a *moduleAdapter) EnginePath(Config) string {
	return a.binaryPath
}
func (a *moduleAdapter) VerifyVersion(context.Context, string, string) error { return nil }
func (a *moduleAdapter) Command(work scancontract.WorkEnvelope, sourceDir, _ string) ([]string, error) {
	for _, input := range a.manifest.Inputs {
		if input == module.InputFilesystem {
			return []string{"module", sourceDir}, nil
		}
	}
	return nil, fmt.Errorf("module %s does not declare filesystem input", a.manifest.ID)
}
func (a *moduleAdapter) Normalize(_ scancontract.WorkEnvelope, raw []byte, _ string) (any, scancontract.ScanSummary, error) {
	out, err := module.ParseOutput(raw, a.manifest, a.manifestDigest)
	if err != nil {
		return nil, scancontract.ScanSummary{}, err
	}
	summary := scancontract.ScanSummary{
		PackageCount: len(out.Packages),
		FindingCount: len(out.Findings),
		WarningCount: len(out.Warnings),
		Truncated:    out.Truncated,
		Warnings:     append([]string{}, out.Warnings...),
	}
	return out, summary, nil
}
func (a *moduleAdapter) NormalizedSchema() string     { return evidence.NormalizedSchema }
func (a *moduleAdapter) SuccessfulExit(code int) bool { return code == 0 }
func (a *moduleAdapter) ExitError(code int, stderr string) scancontract.ScanError {
	return scanErrorRetryable("module_exit", fmt.Errorf("module exited %d: %s", code, tail(strings.TrimSpace(stderr), 700)), false)
}
func (a *moduleAdapter) RawFilename() string         { return "module-output.json" }
func (a *moduleAdapter) RawMediaType() string        { return "application/json" }
func (a *moduleAdapter) RawSchema() string           { return module.OutputSchema }
func (a *moduleAdapter) NormalizedFilename() string  { return "module-normalized.json" }
func (a *moduleAdapter) EngineDataDir(Config) string { return "" }
func (a *moduleAdapter) ScannerEnv(string) []string  { return nil }

// prepareModule downloads the digest-pinned module archive, validates its
// manifest/signature-derived digest, and unpacks it into the disposable run
// workspace. Nothing from the archive executes here.
func (r *Runner) prepareModule(ctx context.Context, work scancontract.WorkEnvelope, workspaceRoot string) (*moduleAdapter, error) {
	if work.Engine.Name != "module" {
		return nil, fmt.Errorf("module scans require engine name \"module\", got %q", work.Engine.Name)
	}
	var ref *scancontract.ArtifactRef
	for i := range work.InputArtifacts {
		if work.InputArtifacts[i].Kind == scancontract.ArtifactModule {
			found := work.InputArtifacts[i]
			ref = &found
			break
		}
	}
	if ref == nil {
		return nil, fmt.Errorf("module scan is missing a pinned module archive artifact")
	}
	file, err := r.client.DownloadInputArtifactToFile(ctx, work.ScanRunID, *ref, module.MaxArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("download module archive: %w", err)
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	archive, err := io.ReadAll(io.LimitReader(file, module.MaxArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read module archive: %w", err)
	}
	if len(archive) > module.MaxArchiveBytes {
		return nil, fmt.Errorf("module archive exceeds %d bytes", module.MaxArchiveBytes)
	}
	manifest, entries, err := module.ParseArchive(archive)
	if err != nil {
		return nil, err
	}
	if manifest.Type != module.TypeScanner {
		return nil, fmt.Errorf("module type %q is not executable as a scan adapter", manifest.Type)
	}
	if manifest.Version != work.Engine.Version {
		return nil, fmt.Errorf("module manifest version %q does not match work version %q", manifest.Version, work.Engine.Version)
	}
	digest, err := manifest.Digest()
	if err != nil {
		return nil, err
	}
	if digest != work.Engine.ConfigSHA256 {
		return nil, fmt.Errorf("module manifest digest %s does not match pinned engine config %s", digest, work.Engine.ConfigSHA256)
	}
	moduleDir := filepath.Join(workspaceRoot, "module")
	if err := os.MkdirAll(moduleDir, 0o700); err != nil {
		return nil, err
	}
	for _, entry := range entries {
		target := filepath.Join(moduleDir, filepath.FromSlash(entry.Path))
		root := filepath.Clean(moduleDir) + string(os.PathSeparator)
		if !strings.HasPrefix(filepath.Clean(target), root) {
			return nil, fmt.Errorf("module archive entry %q escapes module workspace", entry.Path)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(target, entry.Data, os.FileMode(entry.Mode)); err != nil {
			return nil, err
		}
	}
	binaryPath := filepath.Join(moduleDir, filepath.FromSlash(manifest.Entrypoint))
	info, err := os.Stat(binaryPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return nil, fmt.Errorf("module entrypoint %s is not an executable regular file", manifest.Entrypoint)
	}
	return &moduleAdapter{manifest: manifest, manifestDigest: digest, binaryPath: binaryPath}, nil
}

// effectiveModulePolicy enforces manifest capabilities regardless of what the
// control plane sent: empty network allowlist means no network, empty
// write_scope means a read-only sandbox workspace.
func effectiveModulePolicy(sent scancontract.IsolationPolicy, manifest module.Manifest) scancontract.IsolationPolicy {
	policy := module.IsolationPolicy(manifest)
	// Keep agent limits from the work envelope only when they are tighter? The
	// manifest is authoritative for module execution; the work envelope was
	// derived from the same manifest and its digest covers the target/engine.
	_ = sent
	return policy
}
