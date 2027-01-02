package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/detonation"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/scanner/osvscanner"
	"github.com/dvorinka/parcelot/internal/store"
)

const (
	maxIndexedNormalizedBytes = 64 << 20
	maxIndexedRows            = 200000
	maxEvidenceFieldBytes     = 4096
	maxEvidenceSummaryBytes   = 65536
)

var errInvalidNormalizedOutput = errors.New("invalid normalized output")

func invalidEvidence(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errInvalidNormalizedOutput, fmt.Sprintf(format, args...))
}

func checkText(name, value string, limit int, required bool) error {
	if required && strings.TrimSpace(value) == "" {
		return invalidEvidence("%s is required", name)
	}
	if len(value) > limit || strings.ContainsRune(value, 0) {
		return invalidEvidence("%s is oversized or contains NUL", name)
	}
	return nil
}

func checkTexts(name string, values []string) error {
	if len(values) > 1024 {
		return invalidEvidence("%s has too many entries", name)
	}
	for _, v := range values {
		if err := checkText(name, v, maxEvidenceFieldBytes, false); err != nil {
			return err
		}
	}
	return nil
}

// parseNormalizedEvidence strictly decodes a digest-verified normalized-output
// artifact and proves it is internally consistent and agrees with the terminal
// result summary. Nothing is repaired or invented: any inconsistency rejects it.
func parseNormalizedEvidence(data []byte, sha string, scanType scancontract.ScanType, summary scancontract.ScanSummary) (*store.ScanEvidenceInput, error) {
	return parseNormalizedEvidenceForTarget(data, sha, scanType, scancontract.TargetRepositorySnapshot, summary)
}

func parseNormalizedEvidenceForTarget(data []byte, sha string, scanType scancontract.ScanType, targetKind scancontract.TargetKind, summary scancontract.ScanSummary) (*store.ScanEvidenceInput, error) {
	return parseNormalizedEvidenceForTargetWithKey(data, sha, scanType, targetKind, summary, nil)
}

func parseNormalizedEvidenceForTargetWithKey(data []byte, sha string, scanType scancontract.ScanType, targetKind scancontract.TargetKind, summary scancontract.ScanSummary, detonationKey ed25519.PublicKey) (*store.ScanEvidenceInput, error) {
	var probe struct {
		Schema string `json:"schema"`
	}
	probeDecoder := json.NewDecoder(bytes.NewReader(data))
	if err := probeDecoder.Decode(&probe); err != nil {
		return nil, invalidEvidence("decode: %v", err)
	}
	if _, err := probeDecoder.Token(); err != io.EOF {
		return nil, invalidEvidence("trailing data after document")
	}
	switch probe.Schema {
	case evidence.NormalizedSchema:
		return parsePackageNormalizedEvidence(data, sha, scanType, summary)
	case evidence.ObservationsSchema:
		return parseObservationEvidenceForTarget(data, sha, scanType, targetKind, summary)
	case detonation.OutputSchema:
		return parseDetonationEvidence(data, sha, scanType, targetKind, summary, detonationKey)
	default:
		return nil, invalidEvidence("unsupported schema %q", probe.Schema)
	}
}

// parseDetonationEvidence verifies the worker-signed detonation report against
// the worker's registered Ed25519 public key, enforces explicit behavioral
// evidence / non-block-authority labeling, and reuses package evidence
// validation for rows.
func parseDetonationEvidence(data []byte, sha string, scanType scancontract.ScanType, targetKind scancontract.TargetKind, summary scancontract.ScanSummary, publicKey ed25519.PublicKey) (*store.ScanEvidenceInput, error) {
	if scanType != scancontract.ScanDetonation || targetKind != scancontract.TargetPackageArchive {
		return nil, invalidEvidence("detonation evidence is only valid for package-detonation package-archive scans")
	}
	out, report, err := detonation.ParseNormalized(data, publicKey)
	if err != nil {
		return nil, invalidEvidence("detonation output: %v", err)
	}
	if len(out.Packages) != 1 {
		return nil, invalidEvidence("detonation output must contain exactly one package")
	}
	pkg := out.Packages[0]
	if pkg.Ecosystem != report.Ecosystem || pkg.Name != report.PackageName || pkg.Version != report.PackageVersion {
		return nil, invalidEvidence("detonation package row does not match the signed report identity")
	}
	for i, finding := range out.Findings {
		if finding.FindingKind != risk.FindingKindPackageRisk {
			return nil, invalidEvidence("detonation finding %d must use finding_kind %s", i, risk.FindingKindPackageRisk)
		}
		if value, ok := finding.SourceProvenance["behavioral_evidence"].(bool); !ok || !value {
			return nil, invalidEvidence("detonation finding %d must be labeled behavioral_evidence=true", i)
		}
		if value, ok := finding.SourceProvenance["block_authority"].(bool); !ok || value {
			return nil, invalidEvidence("detonation finding %d must declare block_authority=false", i)
		}
	}
	doc := evidence.NormalizedOutput{
		Schema: evidence.NormalizedSchema, ScanType: string(scanType),
		Packages: out.Packages, Findings: out.Findings, Warnings: out.Warnings, Truncated: out.Truncated,
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return nil, invalidEvidence("encode detonation package evidence: %v", err)
	}
	parsed, err := parsePackageNormalizedEvidence(encoded, sha, scanType, summary)
	if err != nil {
		return nil, err
	}
	parsed.Detonation = &store.DetonationEvidence{
		Report: out.Report, ReportSHA256: out.ReportSHA256,
		Signature: out.Signature, SigningKeySHA256: out.SigningKeySHA256,
	}
	return parsed, nil
}

func parsePackageNormalizedEvidence(data []byte, sha string, scanType scancontract.ScanType, summary scancontract.ScanSummary) (*store.ScanEvidenceInput, error) {
	var doc osvscanner.NormalizedOutput
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return nil, invalidEvidence("decode: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalidEvidence("trailing data after document")
	}
	if doc.Schema != osvscanner.NormalizedSchema {
		return nil, invalidEvidence("unsupported schema %q", doc.Schema)
	}
	if doc.ScanType != string(scanType) {
		return nil, invalidEvidence("scan_type %q does not match leased scan type %q", doc.ScanType, scanType)
	}
	if doc.Packages == nil || doc.Findings == nil {
		return nil, invalidEvidence("packages and findings must be arrays")
	}
	if len(doc.Packages) > maxIndexedRows || len(doc.Findings) > maxIndexedRows {
		return nil, invalidEvidence("more than %d rows", maxIndexedRows)
	}
	if len(doc.Packages) != summary.PackageCount || len(doc.Findings) != summary.FindingCount || len(doc.Warnings) != summary.WarningCount {
		return nil, invalidEvidence("document counts (%d packages, %d findings, %d warnings) do not match the result summary (%d, %d, %d)",
			len(doc.Packages), len(doc.Findings), len(doc.Warnings), summary.PackageCount, summary.FindingCount, summary.WarningCount)
	}
	if err := checkTexts("warning", doc.Warnings); err != nil {
		return nil, err
	}
	out := &store.ScanEvidenceInput{
		ScanType: doc.ScanType, Schema: doc.Schema, NormalizedSHA256: sha, Truncated: doc.Truncated,
		Warnings: append([]string{}, doc.Warnings...),
		Packages: make([]store.ScanPackage, 0, len(doc.Packages)), Findings: make([]store.ScanFinding, 0, len(doc.Findings)),
	}
	packages := make(map[string]bool, len(doc.Packages))
	for _, p := range doc.Packages {
		for name, value := range map[string]string{"package ecosystem": p.Ecosystem, "package name": p.Name, "package version": p.Version, "package purl": p.PURL, "package source_path": p.SourcePath} {
			if err := checkText(name, value, maxEvidenceFieldBytes, true); err != nil {
				return nil, err
			}
		}
		if err := checkText("package source_type", p.SourceType, maxEvidenceFieldBytes, false); err != nil {
			return nil, err
		}
		if err := checkTexts("dependency_groups", p.DependencyGroups); err != nil {
			return nil, err
		}
		key := p.PURL + "\x00" + p.SourcePath
		if packages[key] {
			return nil, invalidEvidence("duplicate package %s in %s", p.PURL, p.SourcePath)
		}
		packages[key] = true
		out.Packages = append(out.Packages, store.ScanPackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL, SourcePath: p.SourcePath, SourceType: p.SourceType, DependencyGroups: p.DependencyGroups})
	}
	findings := make(map[string]bool, len(doc.Findings))
	for _, f := range doc.Findings {
		for name, value := range map[string]string{"finding id": f.ID, "finding package_purl": f.PackagePURL, "finding package_name": f.PackageName, "finding package_version": f.PackageVersion, "finding ecosystem": f.Ecosystem, "finding source_path": f.SourcePath} {
			if err := checkText(name, value, maxEvidenceFieldBytes, true); err != nil {
				return nil, err
			}
		}
		for name, value := range map[string]string{"finding severity": f.Severity, "finding published": f.Published, "finding modified": f.Modified} {
			if err := checkText(name, value, maxEvidenceFieldBytes, false); err != nil {
				return nil, err
			}
		}
		if err := checkText("finding summary", f.Summary, maxEvidenceSummaryBytes, false); err != nil {
			return nil, err
		}
		for name, values := range map[string][]string{"aliases": f.Aliases, "fixed_versions": f.FixedVersions, "group_ids": f.GroupIDs} {
			if err := checkTexts(name, values); err != nil {
				return nil, err
			}
		}
		if !evidence.ValidRangeEvaluation(f.RangeEvaluation) {
			return nil, invalidEvidence("range_evaluation %q is unsupported", f.RangeEvaluation)
		}
		if !evidence.ValidSeveritySource(f.SeveritySource) {
			return nil, invalidEvidence("severity_source %q is unsupported", f.SeveritySource)
		}
		if !risk.ValidFindingKind(f.FindingKind) {
			return nil, invalidEvidence("finding_kind %q is unsupported", f.FindingKind)
		}
		if !risk.ValidReachabilityTier(f.ReachabilityTier) {
			return nil, invalidEvidence("reachability_tier %q is unsupported", f.ReachabilityTier)
		}
		if len(f.SourceProvenance) > 32 {
			return nil, invalidEvidence("source_provenance has too many fields")
		}
		provenance, err := json.Marshal(f.SourceProvenance)
		if err != nil || len(provenance) > 8192 {
			return nil, invalidEvidence("source_provenance is invalid or exceeds 8192 bytes")
		}
		if len(f.AffectedRanges) > 128 {
			return nil, invalidEvidence("affected_ranges has too many entries")
		}
		for _, affectedRange := range f.AffectedRanges {
			if err := checkText("affected range type", affectedRange.Type, 64, false); err != nil {
				return nil, err
			}
			if len(affectedRange.Events) > 256 {
				return nil, invalidEvidence("affected range has too many events")
			}
			for _, event := range affectedRange.Events {
				for _, value := range []string{event.Introduced, event.Fixed, event.LastAffected, event.Limit} {
					if err := checkText("affected range event", value, 256, false); err != nil {
						return nil, err
					}
				}
			}
		}
		if !packages[f.PackagePURL+"\x00"+f.SourcePath] {
			return nil, invalidEvidence("finding %s references package %s in %s that is not in the package list", f.ID, f.PackagePURL, f.SourcePath)
		}
		key := f.PackagePURL + "\x00" + f.ID + "\x00" + f.SourcePath
		if findings[key] {
			return nil, invalidEvidence("duplicate finding %s for %s in %s", f.ID, f.PackagePURL, f.SourcePath)
		}
		findings[key] = true
		row := store.ScanFinding{
			VulnerabilityID: f.ID, Aliases: f.Aliases, Summary: f.Summary, Severity: f.Severity, SeveritySource: f.SeveritySource, Published: f.Published, Modified: f.Modified,
			FixedVersions: f.FixedVersions, GroupIDs: f.GroupIDs, Called: f.Called, Reachability: f.Reachability, ReachabilitySource: f.ReachabilitySource, AffectedRanges: f.AffectedRanges, RangeEvaluation: f.RangeEvaluation,
			PackagePURL: f.PackagePURL, PackageName: f.PackageName, PackageVersion: f.PackageVersion, Ecosystem: f.Ecosystem, SourcePath: f.SourcePath,
			FindingKind: risk.NormalizeFindingKind(f.FindingKind), ReachabilityTier: risk.NormalizeReachabilityTier(f.ReachabilityTier), SourceProvenance: f.SourceProvenance,
		}
		if err := row.NormalizeRuntimeObservation(time.Now()); err != nil {
			return nil, invalidEvidence("invalid runtime observation")
		}
		out.Findings = append(out.Findings, row)
	}
	return out, nil
}

// parseObservationEvidence strictly decodes non-package scan observations.
// Redacted matches are accepted only as the canonical redaction marker.
// Prefix/context text around asterisks is not safe: it can contain a second,
// different credential, so arbitrary masked-looking match text cannot pass ingestion.
func parseObservationEvidenceForTarget(data []byte, sha string, scanType scancontract.ScanType, targetKind scancontract.TargetKind, summary scancontract.ScanSummary) (*store.ScanEvidenceInput, error) {
	var doc evidence.NormalizedObservations
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return nil, invalidEvidence("decode: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalidEvidence("trailing data after document")
	}
	if doc.Schema != evidence.ObservationsSchema {
		return nil, invalidEvidence("unsupported schema %q", doc.Schema)
	}
	if doc.ScanType != string(scanType) {
		return nil, invalidEvidence("scan_type %q does not match leased scan type %q", doc.ScanType, scanType)
	}
	wantScope := ""
	switch targetKind {
	case scancontract.TargetFilesystemArchive:
		if scanType != scancontract.ScanSecretDetection && scanType != scancontract.ScanMisconfiguration {
			return nil, invalidEvidence("observation evidence is unsupported for scan type %q", scanType)
		}
		wantScope = evidence.InputScopeFullRepository
	case scancontract.TargetRepositorySnapshot:
		switch scanType {
		case scancontract.ScanSecretDetection:
			wantScope = evidence.InputScopeDependencyAndRecognizedConfig
		case scancontract.ScanMisconfiguration:
			wantScope = evidence.InputScopeIaCConfiguration
		default:
			return nil, invalidEvidence("observation evidence is unsupported for scan type %q", scanType)
		}
	default:
		return nil, invalidEvidence("observation evidence is unsupported for target kind %q", targetKind)
	}
	if doc.InputScope != wantScope {
		return nil, invalidEvidence("input_scope %q does not match scan type %q and target %q", doc.InputScope, scanType, targetKind)
	}
	if doc.Observations == nil {
		return nil, invalidEvidence("observations must be an array")
	}
	if len(doc.Observations) > maxIndexedRows {
		return nil, invalidEvidence("more than %d rows", maxIndexedRows)
	}
	if summary.PackageCount != 0 || len(doc.Observations) != summary.FindingCount || len(doc.Warnings) != summary.WarningCount {
		return nil, invalidEvidence("document counts (%d observations, %d warnings) do not match the result summary (%d packages, %d findings, %d warnings)",
			len(doc.Observations), len(doc.Warnings), summary.PackageCount, summary.FindingCount, summary.WarningCount)
	}
	if err := checkTexts("warning", doc.Warnings); err != nil {
		return nil, err
	}
	out := &store.ScanEvidenceInput{
		ScanType: doc.ScanType, Schema: doc.Schema, InputScope: doc.InputScope, NormalizedSHA256: sha, Truncated: doc.Truncated,
		Warnings: append([]string{}, doc.Warnings...), Packages: []store.ScanPackage{}, Findings: []store.ScanFinding{},
		Observations: make([]store.ScanObservation, 0, len(doc.Observations)),
	}
	observations := make(map[string]bool, len(doc.Observations))
	for _, o := range doc.Observations {
		for name, value := range map[string]string{"observation id": o.ID, "observation kind": o.Kind, "observation title": o.Title, "observation source_path": o.SourcePath, "observation redacted_match": o.RedactedMatch} {
			if err := checkText(name, value, maxEvidenceFieldBytes, true); err != nil {
				return nil, err
			}
		}
		for name, value := range map[string]string{"observation category": o.Category, "observation severity": o.Severity} {
			if err := checkText(name, value, maxEvidenceFieldBytes, false); err != nil {
				return nil, err
			}
		}
		if scanType == scancontract.ScanSecretDetection && o.Kind != "secret" {
			return nil, invalidEvidence("secret-detection observation kind %q is unsupported", o.Kind)
		}
		if scanType == scancontract.ScanMisconfiguration && o.Kind != "misconfiguration" {
			return nil, invalidEvidence("misconfiguration-detection observation kind %q is unsupported", o.Kind)
		}
		if o.StartLine < 0 || o.EndLine < 0 || (o.StartLine == 0 && o.EndLine != 0) || (o.StartLine > 0 && o.EndLine < o.StartLine) || o.StartLine > 100000000 || o.EndLine > 100000000 {
			return nil, invalidEvidence("observation %s has invalid line evidence", o.ID)
		}
		if o.Offset < 0 || o.Offset > 1<<30 {
			return nil, invalidEvidence("observation %s has invalid offset evidence", o.ID)
		}
		if o.RedactedMatch != "[redacted]" {
			return nil, invalidEvidence("observation %s carries no explicit redaction evidence", o.ID)
		}
		key := o.ID + "\x00" + o.SourcePath + "\x00" + fmt.Sprint(o.StartLine) + "\x00" + fmt.Sprint(o.EndLine) + "\x00" + fmt.Sprint(o.Offset)
		if observations[key] {
			return nil, invalidEvidence("duplicate observation %s in %s", o.ID, o.SourcePath)
		}
		observations[key] = true
		out.Observations = append(out.Observations, store.ScanObservation{
			ObservationID: o.ID, Kind: o.Kind, Category: o.Category, Title: o.Title, Severity: o.Severity,
			SourcePath: o.SourcePath, StartLine: o.StartLine, EndLine: o.EndLine, MatchOffset: o.Offset, RedactedMatch: o.RedactedMatch,
		})
	}
	return out, nil
}

// loadResultEvidence reads the normalized-output artifact exactly once, proves
// its SHA-256 against the contract reference, and parses it. It returns a nil
// evidence pointer for non-succeeded results.
func (s *Server) loadResultEvidence(c *gin.Context, runID uuid.UUID, scanType scancontract.ScanType, targetKind scancontract.TargetKind, result scancontract.ResultEnvelope, detonationKey ed25519.PublicKey) (*store.ScanEvidenceInput, error) {
	if result.Status != scancontract.ResultSucceeded {
		return nil, nil
	}
	ref := *result.NormalizedOutput
	if ref.SizeBytes > maxIndexedNormalizedBytes {
		return nil, invalidEvidence("normalized output of %d bytes exceeds the %d byte indexing limit", ref.SizeBytes, maxIndexedNormalizedBytes)
	}
	reader, err := s.Artifacts.Open(c.Request.Context(), ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, ref.SizeBytes+1))
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if int64(len(data)) != ref.SizeBytes || hex.EncodeToString(digest[:]) != ref.SHA256 {
		return nil, invalidEvidence("normalized output bytes changed after verification")
	}
	return parseNormalizedEvidenceForTargetWithKey(data, ref.SHA256, scanType, targetKind, result.Summary, detonationKey)
}
