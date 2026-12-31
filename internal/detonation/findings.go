package detonation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/dvorinka/parcelot/internal/deps"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

const ScanTypeValue = "package-detonation"

// NormalizedOutput is the worker-signed normalized scan evidence for one
// detonation. Report is the canonical parcelot.detonation.v1 document bytes.
type NormalizedOutput struct {
	Schema           string                       `json:"schema"`
	ScanType         string                       `json:"scan_type"`
	Report           json.RawMessage              `json:"report"`
	ReportSHA256     string                       `json:"report_sha256"`
	Signature        string                       `json:"signature"`
	SigningKeySHA256 string                       `json:"signing_key_sha256"`
	Packages         []evidence.NormalizedPackage `json:"packages"`
	Findings         []evidence.NormalizedFinding `json:"findings"`
	Warnings         []string                     `json:"warnings,omitempty"`
	Truncated        bool                         `json:"truncated"`
}

// BuildNormalized converts a signed report into evidence.NormalizedOutput
// shapes without inventing findings. Every finding is explicitly marked as
// behavioral evidence and never sole block authority. The result is a pure
// function of the signed report so the control plane can rebuild and compare it.
func BuildNormalized(report Report, canonical []byte, reportSHA, signature, keyFingerprint string) (NormalizedOutput, error) {
	if len(canonical) == 0 {
		return NormalizedOutput{}, errors.New("canonical detonation report bytes are required")
	}
	sourcePath := "package-archive"
	if report.PackageRoot != "" {
		sourcePath = "package-archive/" + report.PackageRoot
	}
	purl, err := deps.MakePURL(report.Ecosystem, "", report.PackageName, report.PackageVersion)
	if err != nil {
		return NormalizedOutput{}, fmt.Errorf("build package purl: %w", err)
	}
	packageEntry := evidence.NormalizedPackage{
		Ecosystem: report.Ecosystem, Name: report.PackageName, Version: report.PackageVersion,
		PURL: purl, SourcePath: sourcePath, SourceType: "package-archive", DependencyGroups: []string{},
	}
	baseProvenance := func(extra map[string]any) map[string]any {
		provenance := map[string]any{
			"behavioral_evidence":        true,
			"block_authority":            false,
			"evidence_class":             "behavioral",
			"detonation_report_sha256":   reportSHA,
			"detonation_probe_version":   report.ProbeVersion,
			"detonation_signing_key_sha": keyFingerprint,
			"network_policy":             report.NetworkPolicy,
		}
		for key, value := range extra {
			provenance[key] = value
		}
		return provenance
	}
	findings := []evidence.NormalizedFinding{}
	addFinding := func(id, summary, severity string, provenance map[string]any) {
		findings = append(findings, evidence.NormalizedFinding{
			ID: id, Summary: summary, Severity: severity,
			RangeEvaluation: evidence.RangeUnauditedNoEvidence,
			PackagePURL:     purl, PackageName: report.PackageName, PackageVersion: report.PackageVersion,
			Ecosystem: report.Ecosystem, SourcePath: sourcePath,
			FindingKind: risk.FindingKindPackageRisk, ReachabilityTier: risk.ReachabilityTierUnknown,
			SourceProvenance: provenance,
		})
	}
	for _, hook := range report.Hooks {
		severity := "LOW"
		summary := fmt.Sprintf("Install hook %s executed in the detonation sandbox (exit %d)", hook.Name, hook.ExitCode)
		if hook.TimedOut {
			severity = "MEDIUM"
			summary = fmt.Sprintf("Install hook %s exceeded the detonation timeout", hook.Name)
		} else if hook.ExitCode != 0 {
			summary = fmt.Sprintf("Install hook %s executed and failed in the detonation sandbox (exit %d)", hook.Name, hook.ExitCode)
		}
		addFinding("DETONATION-HOOK-"+strings.ToUpper(hook.Name), summary, severity, baseProvenance(map[string]any{
			"hook": hook.Name, "exit_code": hook.ExitCode, "timed_out": hook.TimedOut,
			"duration_ms": hook.DurationMS, "script_sha256": hook.ScriptSHA256,
		}))
	}
	for index, event := range report.NetworkEvents {
		severity := "MEDIUM"
		outcome := "allowed by the egress allowlist"
		if event.Blocked {
			outcome = "blocked by the sandbox network policy"
		}
		target := event.TargetHost
		if target == "" {
			target = "an unresolved target"
		}
		summary := fmt.Sprintf("Install hook %s attempted network egress via %s to %s (%s)", event.Hook, event.Tool, target, outcome)
		addFinding(fmt.Sprintf("DETONATION-NETWORK-%d", index+1), summary, severity, baseProvenance(map[string]any{
			"hook": event.Hook, "tool": event.Tool, "target_host": event.TargetHost,
			"network_policy": event.NetworkPolicy, "allowed": event.Allowed,
			"blocked": event.Blocked, "policy_action": event.PolicyAction,
		}))
	}
	fileIndex := 0
	for _, event := range report.FileEvents {
		if event.Action != "outside_workspace_attempt" {
			continue
		}
		fileIndex++
		addFinding(fmt.Sprintf("DETONATION-FILE-%d", fileIndex),
			fmt.Sprintf("Install hook %s attempted a filesystem write outside the disposable workspace", event.Hook),
			"MEDIUM", baseProvenance(map[string]any{
				"hook": event.Hook, "path": event.Path, "action": event.Action,
			}))
	}
	warnings := append([]string{}, report.Warnings...)
	return NormalizedOutput{
		Schema: OutputSchema, ScanType: ScanTypeValue,
		Report: canonical, ReportSHA256: reportSHA, Signature: signature, SigningKeySHA256: keyFingerprint,
		Packages: []evidence.NormalizedPackage{packageEntry}, Findings: findings,
		Warnings: warnings, Truncated: report.Truncated,
	}, nil
}

// ParseNormalized strictly decodes the signed normalized wrapper and proves the
// report digest/signature against the worker's registered key.
func ParseNormalized(data []byte, publicKey ed25519.PublicKey) (NormalizedOutput, Report, error) {
	if len(data) == 0 || len(data) > MaxOutputBytes {
		return NormalizedOutput{}, Report{}, fmt.Errorf("detonation normalized output size is outside 1 byte..%d bytes", MaxOutputBytes)
	}
	var out NormalizedOutput
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return NormalizedOutput{}, Report{}, fmt.Errorf("decode detonation normalized output: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return NormalizedOutput{}, Report{}, errors.New("trailing data after detonation normalized output")
	}
	if out.Schema != OutputSchema {
		return NormalizedOutput{}, Report{}, fmt.Errorf("unsupported detonation normalized schema %q", out.Schema)
	}
	if out.ScanType != ScanTypeValue {
		return NormalizedOutput{}, Report{}, fmt.Errorf("detonation normalized scan_type %q is unsupported", out.ScanType)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return NormalizedOutput{}, Report{}, errors.New("worker detonation public key is required to verify signed output")
	}
	if out.SigningKeySHA256 != SigningKeySHA256(publicKey) {
		return NormalizedOutput{}, Report{}, errors.New("detonation signing_key_sha256 does not match the registered worker key")
	}
	report, err := VerifySignedReport(out.Report, out.ReportSHA256, out.Signature, publicKey)
	if err != nil {
		return NormalizedOutput{}, Report{}, err
	}
	if out.Packages == nil || out.Findings == nil {
		return NormalizedOutput{}, Report{}, errors.New("detonation normalized packages and findings must be arrays")
	}
	recanonical, err := report.CanonicalBytes()
	if err != nil {
		return NormalizedOutput{}, Report{}, err
	}
	if !bytes.Equal(recanonical, out.Report) {
		return NormalizedOutput{}, Report{}, errors.New("detonation report bytes are not canonical")
	}
	expected, err := BuildNormalized(report, out.Report, out.ReportSHA256, out.Signature, out.SigningKeySHA256)
	if err != nil {
		return NormalizedOutput{}, Report{}, err
	}
	expectedPackages, _ := json.Marshal(expected.Packages)
	gotPackages, _ := json.Marshal(out.Packages)
	if !bytes.Equal(expectedPackages, gotPackages) {
		return NormalizedOutput{}, Report{}, errors.New("detonation packages do not match the signed report")
	}
	expectedFindings, _ := json.Marshal(expected.Findings)
	gotFindings, _ := json.Marshal(out.Findings)
	if !bytes.Equal(expectedFindings, gotFindings) {
		return NormalizedOutput{}, Report{}, errors.New("detonation findings do not match the signed report")
	}
	if out.Truncated != expected.Truncated || len(out.Warnings) != len(expected.Warnings) {
		return NormalizedOutput{}, Report{}, errors.New("detonation warnings/truncation do not match the signed report")
	}
	for i := range expected.Warnings {
		if out.Warnings[i] != expected.Warnings[i] {
			return NormalizedOutput{}, Report{}, errors.New("detonation warnings do not match the signed report")
		}
	}
	return out, report, nil
}

// RiskSignalFromReport builds one explainable package risk signal that carries
// explicit behavioral-evidence labeling and never block authority.
func RiskSignalFromReport(report Report, reportSHA, signature string) risk.Signal {
	evidences := []risk.EvidenceLink{{
		EvidenceType: risk.EvidenceArtifact, EvidenceRef: "parcelot.detonation.v1:sha256:" + reportSHA,
		Description: "signed behavioral detonation report", SHA256: reportSHA,
	}}
	return risk.Signal{
		SignalID: "pkg.behavior.detonation", SignalVersion: "1.0.0", SubjectType: risk.SubjectTypePackage,
		SubjectKey: report.PackageName + "@" + report.PackageVersion, Severity: risk.SeverityLow,
		Confidence: risk.ConfidenceMedium, Title: "Sandboxed detonation behavioral evidence",
		Explanation: "Package install/import hooks were executed in the isolated detonation sandbox. Behavioral evidence is never sole cause for blocking.",
		License:     "Parcelot", Detail: map[string]any{
			"behavioral_evidence": true, "block_authority": false,
			"ecosystem": report.Ecosystem, "hooks": report.Hooks,
			"process_events": report.ProcessEvents, "file_events": report.FileEvents,
			"network_events": report.NetworkEvents, "syscall_telemetry": report.SyscallTelemetry,
			"report_sha256": reportSHA, "signature_present": signature != "",
		}, Evidence: evidences,
	}
}
