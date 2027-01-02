package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/risk"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

// ScanEvidenceInput is the validated content of one normalized-output artifact.
// It is persisted atomically with the terminal result of the run it came from.
// ScanCoverageFile is one dependency file that could not be read or parsed.
type ScanCoverageFile struct {
	Path   string `json:"path"`
	Kind   string `json:"kind,omitempty"`
	Reason string `json:"reason"`
}

// ScanCoverage records structured file-level coverage of one scan.
type ScanCoverage struct {
	FilesRead    int                `json:"files_read"`
	FilesSkipped int                `json:"files_skipped"`
	FilesFailed  int                `json:"files_failed"`
	Skipped      []ScanCoverageFile `json:"skipped"`
	Failed       []ScanCoverageFile `json:"failed"`
}

// IncompleteFiles counts every file that could not contribute evidence.
func (c ScanCoverage) IncompleteFiles() int { return len(c.Failed) + len(c.Skipped) }

// LockfileIncomplete reports whether any incomplete file is a lockfile.
func (c ScanCoverage) LockfileIncomplete() bool {
	for _, f := range append(append([]ScanCoverageFile{}, c.Failed...), c.Skipped...) {
		if f.Kind == "lockfile" {
			return true
		}
	}
	return false
}

func normalizeScanCoverage(c ScanCoverage) ScanCoverage {
	if c.Skipped == nil {
		c.Skipped = []ScanCoverageFile{}
	}
	if c.Failed == nil {
		c.Failed = []ScanCoverageFile{}
	}
	c.FilesSkipped = len(c.Skipped)
	c.FilesFailed = len(c.Failed)
	if c.FilesRead < 0 {
		c.FilesRead = 0
	}
	return c
}

type ScanEvidenceInput struct {
	ScanType         string
	Schema           string
	InputScope       string
	NormalizedSHA256 string
	Truncated        bool
	// CommitSHA is the 40-hex git commit the evidence describes, or empty.
	CommitSHA string
	Branch    string
	// OffDefaultBranch keeps pull-request and feature-branch evidence out of
	// project posture; the zero value counts toward the latest scan.
	OffDefaultBranch bool
	Warnings         []string
	Coverage         ScanCoverage
	Packages         []ScanPackage
	Findings         []ScanFinding
	Observations     []ScanObservation
	// Detonation carries the worker-signed behavioral report for
	// package-detonation runs; nil for every other scan type.
	Detonation *DetonationEvidence
}

// DetonationEvidence is the signed normalized detonation report persisted in
// the same transaction as its scan evidence.
type DetonationEvidence struct {
	Report           json.RawMessage
	ReportSHA256     string
	Signature        string
	SigningKeySHA256 string
}

type ScanPackage struct {
	Ecosystem        string   `json:"ecosystem"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	PURL             string   `json:"purl"`
	SourcePath       string   `json:"source_path"`
	SourceType       string   `json:"source_type"`
	DependencyGroups []string `json:"dependency_groups"`
}

type ScanObservation struct {
	ObservationID string `json:"observation_id"`
	Kind          string `json:"kind"`
	Category      string `json:"category"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	SourcePath    string `json:"source_path"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
	MatchOffset   int64  `json:"match_offset"`
	RedactedMatch string `json:"redacted_match"`
}

type ScanFinding struct {
	VulnerabilityID        string                   `json:"vulnerability_id"`
	Aliases                []string                 `json:"aliases"`
	Summary                string                   `json:"summary"`
	Severity               string                   `json:"severity"`
	SeveritySource         string                   `json:"severity_source"`
	Published              string                   `json:"published"`
	Modified               string                   `json:"modified"`
	FixedVersions          []string                 `json:"fixed_versions"`
	GroupIDs               []string                 `json:"group_ids"`
	Called                 *bool                    `json:"called"`
	Reachability           string                   `json:"reachability"`
	ReachabilitySource     string                   `json:"reachability_source"`
	AffectedRanges         []evidence.AffectedRange `json:"affected_ranges"`
	RangeEvaluation        string                   `json:"range_evaluation"`
	PackagePURL            string                   `json:"package_purl"`
	PackageName            string                   `json:"package_name"`
	PackageVersion         string                   `json:"package_version"`
	Ecosystem              string                   `json:"ecosystem"`
	SourcePath             string                   `json:"source_path"`
	FindingKind            string                   `json:"finding_kind"`
	ReachabilityTier       string                   `json:"reachability_tier"`
	SourceProvenance       map[string]any           `json:"source_provenance"`
	Owner                  string                   `json:"owner"`
	IntelligenceSnapshotID string                   `json:"intelligence_snapshot_id,omitempty"`
	Assessment             *FindingAssessment       `json:"assessment,omitempty"`
	EvidenceQuality        EvidenceQuality          `json:"evidence_quality"`
}

// ScanEvidence is the per-run ingestion record. Counts equal the persisted rows.
type ScanEvidence struct {
	ScanRunID           uuid.UUID    `json:"scan_run_id"`
	ScanRequestID       uuid.UUID    `json:"scan_request_id"`
	ProjectID           uuid.UUID    `json:"project_id"`
	ScanType            string       `json:"scan_type"`
	Schema              string       `json:"schema"`
	InputScope          string       `json:"input_scope"`
	NormalizedSHA256    string       `json:"normalized_sha256"`
	PackageCount        int          `json:"package_count"`
	FindingCount        int          `json:"finding_count"`
	Truncated           bool         `json:"truncated"`
	Warnings            []string     `json:"warnings"`
	Coverage            ScanCoverage `json:"coverage"`
	IncompleteFileCount int          `json:"incomplete_file_count"`
	FinishedAt          time.Time    `json:"finished_at"`
	CommitSHA           string       `json:"commit_sha"`
	Branch              string       `json:"branch"`
	OnDefaultBranch     bool         `json:"on_default_branch"`
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nonNilRanges(v []evidence.AffectedRange) []evidence.AffectedRange {
	if v == nil {
		return []evidence.AffectedRange{}
	}
	return v
}

func scanFinding(row pgx.Row) (ScanFinding, error) {
	var f ScanFinding
	var ranges, provenance []byte
	if err := row.Scan(&f.VulnerabilityID, &f.Aliases, &f.Summary, &f.Severity, &f.Published, &f.Modified, &f.FixedVersions, &f.GroupIDs, &f.Called,
		&ranges, &f.RangeEvaluation, &f.PackagePURL, &f.PackageName, &f.PackageVersion, &f.Ecosystem, &f.SourcePath, &f.SeveritySource, &f.Reachability, &f.ReachabilitySource,
		&f.FindingKind, &f.ReachabilityTier, &provenance); err != nil {
		return ScanFinding{}, err
	}
	if len(ranges) == 0 {
		f.AffectedRanges = []evidence.AffectedRange{}
	} else if err := json.Unmarshal(ranges, &f.AffectedRanges); err != nil {
		return ScanFinding{}, fmt.Errorf("decode affected ranges: %w", err)
	}
	if len(provenance) > 0 {
		if err := json.Unmarshal(provenance, &f.SourceProvenance); err != nil {
			return ScanFinding{}, fmt.Errorf("decode source provenance: %w", err)
		}
	}
	f.FindingKind = risk.NormalizeFindingKind(f.FindingKind)
	f.ReachabilityTier = risk.NormalizeReachabilityTier(f.ReachabilityTier)
	if f.SourceProvenance == nil {
		f.SourceProvenance = map[string]any{}
	}
	PopulateScanFindingEvidenceQuality(&f)
	return f, nil
}

// NormalizeScanFindingReachability resolves the stored reachability pair for
// a ScanFinding. Invalid values fall back to the Called signal or unknown;
// the source is preserved only when reachability was explicitly supplied.
func NormalizeScanFindingReachability(f ScanFinding) (string, string) {
	reach := strings.ToLower(strings.TrimSpace(f.Reachability))
	src := strings.TrimSpace(f.ReachabilitySource)
	if !evidence.ValidReachability(reach) || reach == "" {
		reach = evidence.NormalizeReachability("", f.Called)
		if f.Called != nil && src == "" {
			src = "callgraph"
		}
	}
	if len(src) > 64 {
		src = src[:64]
	}
	return reach, src
}

// NormalizeRuntimeObservation enforces the same time and privacy bounds at
// both upload boundaries. Non-dependency scanners may have their own runtime tier.
func (f *ScanFinding) NormalizeRuntimeObservation(now time.Time) error {
	value, hasObservation := f.SourceProvenance["runtime_observation"]
	runtimeSource := strings.TrimSpace(f.ReachabilitySource) == "runtime"
	runtimeTier := risk.NormalizeReachabilityTier(f.ReachabilityTier) == risk.ReachabilityTierRuntime
	kind := risk.NormalizeFindingKind(f.FindingKind)
	dependency := kind == risk.FindingKindDependencyVulnerability
	needsWindow := runtimeTier && (dependency || !risk.ValidFindingKind(kind))
	if !hasObservation && !runtimeSource && !needsWindow {
		return nil
	}
	r, err := evidence.DecodeRuntimeObservation(value, f.PackagePURL, now)
	if err != nil || !runtimeSource || !runtimeTier || !dependency || r.ExpiresAt <= now.Unix() ||
		len(f.SourceProvenance) != 1 || strings.TrimSpace(f.VulnerabilityID) == "" ||
		(r.Kind == "function" && (f.Reachability != "reachable" || f.Called == nil || !*f.Called)) ||
		(r.Kind == "module" && (f.Reachability != "imported" || f.Called != nil || r.StaticReachability == "reachable")) {
		return fmt.Errorf("%w: invalid runtime observation", ErrInvalid)
	}
	f.SourceProvenance["runtime_observation"] = r
	return nil
}

// NormalizeScanFindingMetadata validates and defaults finding kind, reachability
// evidence tier and source provenance. Malformed metadata fails closed.
func NormalizeScanFindingMetadata(f *ScanFinding) error {
	if f == nil {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(f.FindingKind))
	if !risk.ValidFindingKind(kind) {
		return fmt.Errorf("%w: unsupported finding_kind %q", ErrInvalid, f.FindingKind)
	}
	tier := strings.ToLower(strings.TrimSpace(f.ReachabilityTier))
	if !risk.ValidReachabilityTier(tier) {
		return fmt.Errorf("%w: unsupported reachability_tier %q", ErrInvalid, f.ReachabilityTier)
	}
	f.FindingKind = risk.NormalizeFindingKind(kind)
	f.ReachabilityTier = risk.NormalizeReachabilityTier(tier)
	if f.SourceProvenance == nil {
		f.SourceProvenance = map[string]any{}
	}
	if err := f.NormalizeRuntimeObservation(time.Now()); err != nil {
		return err
	}
	raw, err := json.Marshal(f.SourceProvenance)
	if err != nil {
		return fmt.Errorf("%w: source_provenance is not valid JSON", ErrInvalid)
	}
	if len(raw) > 8192 {
		return fmt.Errorf("%w: source_provenance exceeds 8192 bytes", ErrInvalid)
	}
	return nil
}

// Use the same as-of time for results, filters, aggregate counts and posture.
// Compare JSON numbers directly so untrusted provenance cannot cause a cast error.
const expiredRuntimeSQL = `f.reachability_source='runtime' AND
	f.source_provenance #> '{runtime_observation,expires_at}' <= to_jsonb(evidence_clock.as_of)`

const scanClockSQL = ` CROSS JOIN (SELECT extract(epoch FROM now()) AS as_of) evidence_clock `

const effectiveReachSQL = `CASE WHEN ` + expiredRuntimeSQL + `
	THEN f.source_provenance #>> '{runtime_observation,static_reachability}' ELSE f.reachability END`

const reachabilityCols = effectiveReachSQL + ` AS reachability,
	CASE WHEN ` + expiredRuntimeSQL + ` THEN f.source_provenance #>> '{runtime_observation,static_source}' ELSE f.reachability_source END AS reachability_source,
	f.finding_kind,
	CASE WHEN ` + expiredRuntimeSQL + ` THEN f.source_provenance #>> '{runtime_observation,static_tier}' ELSE f.reachability_tier END AS reachability_tier,
	f.source_provenance`

const scanFindingCols = `f.vulnerability_id, f.aliases, f.summary, f.severity, f.published, f.modified, f.fixed_versions, f.group_ids,
	CASE WHEN ` + expiredRuntimeSQL + ` THEN CASE f.source_provenance #>> '{runtime_observation,static_reachability}'
		WHEN 'reachable' THEN true WHEN 'unreachable' THEN false END ELSE f.called END,
	f.affected_ranges, f.range_evaluation, f.package_purl, f.package_name, f.package_version, f.ecosystem, f.source_path, f.severity_source, ` + reachabilityCols

// DeduplicateScanPackages merges duplicate (purl, source_path) entries so
// repeated nested lockfile dependencies persist cleanly against the unique key.
func DeduplicateScanPackages(pkgs []ScanPackage) []ScanPackage {
	if len(pkgs) <= 1 {
		return pkgs
	}
	type pkgKey struct {
		purl, sourcePath string
	}
	index := make(map[pkgKey]int, len(pkgs))
	out := make([]ScanPackage, 0, len(pkgs))
	for _, p := range pkgs {
		k := pkgKey{purl: p.PURL, sourcePath: p.SourcePath}
		if existingIdx, ok := index[k]; ok {
			out[existingIdx].DependencyGroups = mergeSortedStrings(out[existingIdx].DependencyGroups, p.DependencyGroups)
			continue
		}
		index[k] = len(out)
		p.DependencyGroups = mergeSortedStrings(nil, p.DependencyGroups)
		out = append(out, p)
	}
	return out
}

// DeduplicateScanFindings removes duplicate (package_purl, vulnerability_id, source_path) entries.
func DeduplicateScanFindings(findings []ScanFinding) []ScanFinding {
	if len(findings) <= 1 {
		return findings
	}
	type findingKey struct {
		purl, vulnID, sourcePath string
	}
	seen := make(map[findingKey]bool, len(findings))
	out := make([]ScanFinding, 0, len(findings))
	for _, f := range findings {
		k := findingKey{purl: f.PackagePURL, vulnID: f.VulnerabilityID, sourcePath: f.SourcePath}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// DeduplicateScanObservations removes duplicate (observation_id, source_path, start_line, end_line, match_offset) entries.
func DeduplicateScanObservations(items []ScanObservation) []ScanObservation {
	if len(items) <= 1 {
		return items
	}
	type obsKey struct {
		id, sourcePath     string
		startLine, endLine int
		offset             int64
	}
	seen := make(map[obsKey]bool, len(items))
	out := make([]ScanObservation, 0, len(items))
	for _, o := range items {
		k := obsKey{id: o.ObservationID, sourcePath: o.SourcePath, startLine: o.StartLine, endLine: o.EndLine, offset: o.MatchOffset}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, o)
	}
	return out
}

func mergeSortedStrings(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(base)+len(extra))
	merged := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if trimmed := strings.TrimSpace(s); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			merged = append(merged, trimmed)
		}
	}
	for _, s := range extra {
		if trimmed := strings.TrimSpace(s); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			merged = append(merged, trimmed)
		}
	}
	sort.Strings(merged)
	return merged
}

// ValidCommitSHA reports whether value is a lowercase 40-hex git commit id.
// Parcelot's providers serve SHA-1 repositories; other digests are not commits.
func ValidCommitSHA(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func insertScanEvidence(ctx context.Context, tx pgx.Tx, run ScanRun, finishedAt time.Time, in ScanEvidenceInput) error {
	if in.CommitSHA != "" && !ValidCommitSHA(in.CommitSHA) {
		return fmt.Errorf("scan evidence commit %q is not a 40-hex git commit", in.CommitSHA)
	}
	if in.CommitSHA == "" {
		// Snapshot targets name the inventoried default-branch commit.
		var kind, reference, branch string
		err := tx.QueryRow(ctx, `
			SELECT COALESCE(r.target->>'kind', ''), COALESCE(r.target->>'reference', ''), COALESCE(s.default_branch, '')
			FROM scan_requests r
			LEFT JOIN repository_snapshots s ON s.id::text = r.target->>'snapshot_id'
			WHERE r.id = $1`, run.ScanRequestID).Scan(&kind, &reference, &branch)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if kind == "repository-snapshot" && ValidCommitSHA(reference) {
			in.CommitSHA = reference
			if in.Branch == "" {
				in.Branch = branch
			}
		}
	}
	in.Packages = DeduplicateScanPackages(in.Packages)
	in.Findings = DeduplicateScanFindings(in.Findings)
	in.Observations = DeduplicateScanObservations(in.Observations)
	warnings, err := json.Marshal(nonNil(in.Warnings))
	if err != nil {
		return err
	}
	coverage := normalizeScanCoverage(in.Coverage)
	coverageJSON, err := json.Marshal(coverage)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, input_scope, normalized_sha256,
			package_count, finding_count, truncated, warnings, coverage, incomplete_file_count, finished_at, commit_sha, branch, on_default_branch)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		run.ID, run.OrgID, run.ProjectID, run.ScanRequestID, in.ScanType, in.Schema, in.InputScope, in.NormalizedSHA256,
		len(in.Packages), len(in.Findings)+len(in.Observations), in.Truncated, string(warnings), string(coverageJSON), coverage.IncompleteFiles(), finishedAt,
		in.CommitSHA, in.Branch, !in.OffDefaultBranch); err != nil {
		return err
	}
	pkgRows := make([][]any, 0, len(in.Packages))
	for _, p := range in.Packages {
		pkgRows = append(pkgRows, []any{run.ID, run.OrgID, p.Ecosystem, p.Name, p.Version, p.PURL, p.SourcePath, p.SourceType, nonNil(p.DependencyGroups)})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"scan_packages"},
		[]string{"scan_run_id", "org_id", "ecosystem", "name", "version", "purl", "source_path", "source_type", "dependency_groups"},
		pgx.CopyFromRows(pkgRows)); err != nil {
		return err
	}
	findingRows := make([][]any, 0, len(in.Findings))
	for _, f := range in.Findings {
		if err := NormalizeScanFindingMetadata(&f); err != nil {
			return err
		}
		ranges, err := json.Marshal(nonNilRanges(f.AffectedRanges))
		if err != nil {
			return fmt.Errorf("marshal affected ranges: %w", err)
		}
		provenance, err := json.Marshal(f.SourceProvenance)
		if err != nil {
			return fmt.Errorf("marshal source provenance: %w", err)
		}
		reach, reachSrc := NormalizeScanFindingReachability(f)
		findingRows = append(findingRows, []any{run.ID, run.OrgID, f.VulnerabilityID, nonNil(f.Aliases), f.Summary, f.Severity, f.Published, f.Modified,
			nonNil(f.FixedVersions), nonNil(f.GroupIDs), f.Called, string(ranges), f.RangeEvaluation, f.PackagePURL, f.PackageName, f.PackageVersion, f.Ecosystem, f.SourcePath, f.SeveritySource, reach, reachSrc,
			f.FindingKind, f.ReachabilityTier, string(provenance)})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"scan_findings"},
		[]string{"scan_run_id", "org_id", "vulnerability_id", "aliases", "summary", "severity", "published", "modified",
			"fixed_versions", "group_ids", "called", "affected_ranges", "range_evaluation", "package_purl", "package_name", "package_version", "ecosystem", "source_path", "severity_source", "reachability", "reachability_source",
			"finding_kind", "reachability_tier", "source_provenance"},
		pgx.CopyFromRows(findingRows)); err != nil {
		return err
	}
	observationRows := make([][]any, 0, len(in.Observations))
	for _, o := range in.Observations {
		observationRows = append(observationRows, []any{run.ID, run.OrgID, o.ObservationID, o.Kind, o.Category, o.Title, o.Severity, o.SourcePath, o.StartLine, o.EndLine, o.MatchOffset, o.RedactedMatch})
	}
	_, err = tx.CopyFrom(ctx, pgx.Identifier{"scan_observations"},
		[]string{"scan_run_id", "org_id", "observation_id", "kind", "category", "title", "severity", "source_path", "start_line", "end_line", "match_offset", "redacted_match"},
		pgx.CopyFromRows(observationRows))
	return err
}

const scanEvidenceCols = `scan_run_id, scan_request_id, project_id, scan_type, schema, input_scope, normalized_sha256,
	package_count, finding_count, truncated, warnings, coverage, incomplete_file_count, finished_at, commit_sha, branch, on_default_branch`

func scanEvidence(row pgx.Row) (ScanEvidence, error) {
	var e ScanEvidence
	var warnings, coverage []byte
	if err := row.Scan(&e.ScanRunID, &e.ScanRequestID, &e.ProjectID, &e.ScanType, &e.Schema, &e.InputScope, &e.NormalizedSHA256,
		&e.PackageCount, &e.FindingCount, &e.Truncated, &warnings, &coverage, &e.IncompleteFileCount, &e.FinishedAt, &e.CommitSHA, &e.Branch, &e.OnDefaultBranch); err != nil {
		return ScanEvidence{}, err
	}
	if err := json.Unmarshal(warnings, &e.Warnings); err != nil {
		return ScanEvidence{}, err
	}
	if len(coverage) == 0 {
		e.Coverage = normalizeScanCoverage(ScanCoverage{})
	} else if err := json.Unmarshal(coverage, &e.Coverage); err != nil {
		return ScanEvidence{}, err
	} else {
		e.Coverage = normalizeScanCoverage(e.Coverage)
	}
	return e, nil
}

// ScanEvidenceForRequest returns the ingestion record of the succeeded run of a request.
func (s *Store) ScanEvidenceForRequest(ctx context.Context, orgID, requestID uuid.UUID) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE org_id=$1 AND scan_request_id=$2 ORDER BY finished_at DESC LIMIT 1`, orgID, requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

// LatestScanEvidence returns the most recently finished default-branch
// evidence for a project and scan type.
func (s *Store) LatestScanEvidence(ctx context.Context, orgID, projectID uuid.UUID, scanType string) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND on_default_branch ORDER BY finished_at DESC, created_at DESC LIMIT 1`, orgID, projectID, scanType))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

// LatestScanUploadEvidence returns the most recent finished evidence for a
// project and scan type regardless of branch, so the UI can explain uploads
// that do not count toward default-branch posture.
func (s *Store) LatestScanUploadEvidence(ctx context.Context, orgID, projectID uuid.UUID, scanType string) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 ORDER BY finished_at DESC, created_at DESC LIMIT 1`, orgID, projectID, scanType))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

func (s *Store) ScanFindings(ctx context.Context, orgID, runID uuid.UUID, limit, offset int) ([]ScanFinding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+scanFindingCols+`
		FROM scan_findings f `+scanClockSQL+` WHERE org_id=$1 AND scan_run_id=$2
		ORDER BY vulnerability_id, package_purl, source_path LIMIT $3 OFFSET $4`, orgID, runID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanFinding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

const scanObservationCols = `observation_id, kind, category, title, severity, source_path, start_line, end_line, match_offset, redacted_match`

func scanObservation(row pgx.Row) (ScanObservation, error) {
	var o ScanObservation
	err := row.Scan(&o.ObservationID, &o.Kind, &o.Category, &o.Title, &o.Severity, &o.SourcePath, &o.StartLine, &o.EndLine, &o.MatchOffset, &o.RedactedMatch)
	return o, err
}

func (s *Store) ScanObservations(ctx context.Context, orgID, runID uuid.UUID, limit, offset int) ([]ScanObservation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+scanObservationCols+`
		FROM scan_observations WHERE org_id=$1 AND scan_run_id=$2
		ORDER BY source_path, start_line, match_offset, observation_id LIMIT $3 OFFSET $4`, orgID, runID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanObservation{}
	for rows.Next() {
		o, err := scanObservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SBOMCatalogEntry summarizes one exportable persisted scan evidence record.
type SBOMCatalogEntry struct {
	ScanRequestID    uuid.UUID `json:"scan_request_id"`
	ScanRunID        uuid.UUID `json:"scan_run_id"`
	ProjectID        uuid.UUID `json:"project_id"`
	ProjectName      string    `json:"project_name"`
	ScanType         string    `json:"scan_type"`
	EngineName       string    `json:"engine_name"`
	EngineVersion    string    `json:"engine_version"`
	CommitSHA        string    `json:"commit_sha"`
	NormalizedSHA256 string    `json:"normalized_sha256"`
	PackageCount     int       `json:"package_count"`
	FindingCount     int       `json:"finding_count"`
	Truncated        bool      `json:"truncated"`
	FinishedAt       time.Time `json:"finished_at"`
}

const scanPackageCols = `ecosystem, name, version, purl, source_path, source_type, dependency_groups`
const prefixedScanPackageCols = `p.ecosystem, p.name, p.version, p.purl, p.source_path, p.source_type, p.dependency_groups`

func scanPackage(row pgx.Row) (ScanPackage, error) {
	var p ScanPackage
	err := row.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.PURL, &p.SourcePath, &p.SourceType, &p.DependencyGroups)
	return p, err
}

// ScanFindingSourcePaths returns the distinct source paths represented in one
// persisted scan run. Notification routing resolves these to CODEOWNERS owners.
func (s *Store) ScanFindingSourcePaths(ctx context.Context, orgID, runID uuid.UUID) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT source_path FROM scan_findings
		WHERE org_id=$1 AND scan_run_id=$2 ORDER BY source_path`, orgID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ScanPackages(ctx context.Context, orgID, runID uuid.UUID, limit, offset int) ([]ScanPackage, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+scanPackageCols+`
		FROM scan_packages WHERE org_id=$1 AND scan_run_id=$2
		ORDER BY purl, source_path LIMIT $3 OFFSET $4`, orgID, runID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanPackage{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SBOMCatalogSummary summarizes persisted SBOM-exportable scan evidence across all matched records.
type SBOMCatalogSummary struct {
	Total               int `json:"total"`
	SyftCount           int `json:"syft_count"`
	DependencyScanCount int `json:"dependency_scan_count"`
	ProjectsCovered     int `json:"projects_covered"`
}

// SBOMCatalogFilter configures filtering and deduplication for SBOMCatalogFiltered.
type SBOMCatalogFilter struct {
	ProjectID  *uuid.UUID
	ScanType   string
	Query      string
	LatestOnly bool
	Limit      int
	Offset     int
}

// SBOMCatalog lists persisted scan evidence eligible for CycloneDX/SPDX SBOM export.
func (s *Store) SBOMCatalog(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, scanType string, limit, offset int) ([]SBOMCatalogEntry, int, error) {
	rows, _, total, err := s.SBOMCatalogFiltered(ctx, orgID, SBOMCatalogFilter{
		ProjectID: projectID,
		ScanType:  scanType,
		Limit:     limit,
		Offset:    offset,
	})
	return rows, total, err
}

// SBOMCatalogFiltered lists persisted SBOM-exportable scan evidence with optional
// search, latest-per-repo grouping, and full-catalog summary counts.
func (s *Store) SBOMCatalogFiltered(ctx context.Context, orgID uuid.UUID, filter SBOMCatalogFilter) ([]SBOMCatalogEntry, SBOMCatalogSummary, int, error) {
	scanType := strings.TrimSpace(filter.ScanType)
	if scanType != "" && scanType != "sbom-analysis" && scanType != "dependency-vulnerabilities" {
		return nil, SBOMCatalogSummary{}, 0, fmt.Errorf("unsupported sbom scan_type %q", filter.ScanType)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := "e.org_id=$1 AND e.scan_type IN ('sbom-analysis', 'dependency-vulnerabilities')"
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND e.project_id=$%d", len(args))
	}
	if scanType != "" {
		args = append(args, scanType)
		where += fmt.Sprintf(" AND e.scan_type=$%d", len(args))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		where += fmt.Sprintf(" AND (lower(p.repo_full_name) LIKE $%d OR lower(COALESCE(r.engine->>'name', '')) LIKE $%d OR lower(COALESCE(r.target->>'reference', '')) LIKE $%d OR e.commit_sha LIKE $%d)", pos, pos, pos, pos)
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "e.project_id", where, args)

	baseCTE := `
		WITH matched AS (
			SELECT e.scan_request_id, e.scan_run_id, e.project_id, p.repo_full_name AS project_name, e.scan_type,
				COALESCE(r.engine->>'name', '') AS engine_name,
				COALESCE(r.engine->>'version', '') AS engine_version,
				e.commit_sha, e.on_default_branch,
				e.normalized_sha256, e.package_count, e.finding_count, e.truncated, e.finished_at, e.created_at
			FROM scan_evidence e
			JOIN scan_requests r ON r.id = e.scan_request_id
			JOIN projects p ON p.id = e.project_id
			WHERE ` + where + `
		), scoped AS (`
	if filter.LatestOnly {
		baseCTE += `
			SELECT DISTINCT ON (project_id) *
			FROM matched
			WHERE on_default_branch
			ORDER BY project_id, (scan_type = 'sbom-analysis') DESC, finished_at DESC, created_at DESC`
	} else {
		baseCTE += `
			SELECT * FROM matched`
	}
	baseCTE += `
		)`

	var summary SBOMCatalogSummary
	if err := s.pool.QueryRow(ctx, baseCTE+`
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE scan_type = 'sbom-analysis')::int,
			COUNT(*) FILTER (WHERE scan_type = 'dependency-vulnerabilities')::int,
			COUNT(DISTINCT project_id)::int
		FROM scoped`, args...).Scan(
		&summary.Total, &summary.SyftCount, &summary.DependencyScanCount, &summary.ProjectsCovered,
	); err != nil {
		return nil, SBOMCatalogSummary{}, 0, err
	}

	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, baseCTE+`
		SELECT scan_request_id, scan_run_id, project_id, project_name, scan_type,
			engine_name, engine_version, commit_sha, normalized_sha256, package_count,
			finding_count, truncated, finished_at
		FROM scoped
		ORDER BY finished_at DESC, created_at DESC
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, SBOMCatalogSummary{}, 0, err
	}
	defer rows.Close()
	out := []SBOMCatalogEntry{}
	for rows.Next() {
		var row SBOMCatalogEntry
		if err := rows.Scan(&row.ScanRequestID, &row.ScanRunID, &row.ProjectID, &row.ProjectName, &row.ScanType,
			&row.EngineName, &row.EngineVersion, &row.CommitSHA, &row.NormalizedSHA256, &row.PackageCount,
			&row.FindingCount, &row.Truncated, &row.FinishedAt); err != nil {
			return nil, SBOMCatalogSummary{}, 0, err
		}
		out = append(out, row)
	}
	return out, summary, summary.Total, rows.Err()
}

// ScanPackagesOnlyIn returns packages present in run `in` but absent from run
// `notIn`, keyed by (purl, source path) with an exact total count.
func (s *Store) ScanPackagesOnlyIn(ctx context.Context, orgID, inRunID, notInRunID uuid.UUID, limit int) ([]ScanPackage, int, error) {
	const from = `FROM scan_packages p WHERE p.org_id=$1 AND p.scan_run_id=$2 AND NOT EXISTS (
		SELECT 1 FROM scan_packages b WHERE b.org_id=$1 AND b.scan_run_id=$3
		AND b.purl=p.purl AND b.source_path=p.source_path)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) `+from, orgID, inRunID, notInRunID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+prefixedScanPackageCols+` `+from+`
		ORDER BY p.purl, p.source_path LIMIT $4`, orgID, inRunID, notInRunID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ScanPackage{}
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// PreviousScanEvidence returns the latest default-branch evidence of the same
// project and scan type that finished before head, so pull-request scans diff
// against the default-branch baseline.
func (s *Store) PreviousScanEvidence(ctx context.Context, orgID uuid.UUID, head ScanEvidence) (ScanEvidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence
		WHERE org_id=$1 AND project_id=$2 AND scan_type=$3 AND scan_run_id<>$4 AND finished_at<=$5 AND on_default_branch
		ORDER BY finished_at DESC, created_at DESC LIMIT 1`, orgID, head.ProjectID, head.ScanType, head.ScanRunID, head.FinishedAt))
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanEvidence{}, ErrNotFound
	}
	return e, err
}

// ScanFindingsOnlyIn returns findings present in run `in` but absent from run
// `notIn`, keyed by (package purl, vulnerability id, source path) — the same
// uniqueness the persisted rows enforce — plus the exact total.
func (s *Store) ScanFindingsOnlyIn(ctx context.Context, orgID, in, notIn uuid.UUID, limit int) ([]ScanFinding, int, error) {
	const from = `FROM scan_findings f ` + scanClockSQL + ` WHERE f.org_id=$1 AND f.scan_run_id=$2 AND NOT EXISTS (
		SELECT 1 FROM scan_findings b WHERE b.org_id=$1 AND b.scan_run_id=$3
		AND b.package_purl=f.package_purl AND b.vulnerability_id=f.vulnerability_id AND b.source_path=f.source_path)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) `+from, orgID, in, notIn).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+scanFindingCols+` `+from+`
		ORDER BY f.vulnerability_id, f.package_purl, f.source_path LIMIT $4`, orgID, in, notIn, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ScanFinding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// PortfolioFinding enriches a latest-scan dependency finding with project metadata,
// KEV/EPSS intelligence, active VEX assessment, and linked GitHub automation state.
type PortfolioFinding struct {
	ID                 uuid.UUID      `json:"id"`
	ProjectID          uuid.UUID      `json:"project_id"`
	ProjectName        string         `json:"project_name"`
	ScanRunID          uuid.UUID      `json:"scan_run_id"`
	Fingerprint        string         `json:"fingerprint"`
	VulnerabilityID    string         `json:"vulnerability_id"`
	Aliases            []string       `json:"aliases"`
	Summary            string         `json:"summary"`
	Severity           string         `json:"severity"`
	SeveritySource     string         `json:"severity_source"`
	EffectiveSeverity  string         `json:"effective_severity"`
	FixedVersions      []string       `json:"fixed_versions"`
	RangeEvaluation    string         `json:"range_evaluation"`
	Reachability       string         `json:"reachability"`
	ReachabilitySource string         `json:"reachability_source"`
	FindingKind        string         `json:"finding_kind"`
	ReachabilityTier   string         `json:"reachability_tier"`
	SourceProvenance   map[string]any `json:"source_provenance"`
	PackagePURL        string         `json:"package_purl"`
	PackageName        string         `json:"package_name"`
	PackageVersion     string         `json:"package_version"`
	Ecosystem          string         `json:"ecosystem"`
	SourcePath         string         `json:"source_path"`
	Owner              string         `json:"owner"`
	DependencyGroups   []string       `json:"dependency_groups"`
	Exposure           string         `json:"exposure"`
	Environments       []string       `json:"environments"`
	Production         bool           `json:"production"`
	FinishedAt         time.Time      `json:"finished_at"`
	KEVExploited       bool           `json:"kev_exploited"`
	MaxEPSS            *float64       `json:"max_epss"`
	SourceKeys         []string       `json:"source_keys"`
	CWEs               []string       `json:"cwes"`
	Active             bool           `json:"active"`
	AssessmentState    string         `json:"assessment_state"`
	// AssessmentExpiresAt is set when the active assessment is time-boxed,
	// e.g. a `@parcelot ignore` deferral.
	AssessmentExpiresAt    *time.Time            `json:"assessment_expires_at,omitempty"`
	OpenPRURL              string                `json:"open_pr_url"`
	OpenPRNumber           int                   `json:"open_pr_number"`
	OpenIssueURL           string                `json:"open_issue_url"`
	OpenIssueNumber        int                   `json:"open_issue_number"`
	EvidenceQuality        EvidenceQuality       `json:"evidence_quality"`
	IntelligenceSnapshotID string                `json:"intelligence_snapshot_id,omitempty"`
	SSVCDecision           string                `json:"ssvc_decision,omitempty"`
	SSVC                   *intel.SSVCEvaluation `json:"ssvc,omitempty"`
	CVSSV4Score            *float64              `json:"cvss_v4_score,omitempty"`
	CVSSV4Vector           string                `json:"cvss_v4_vector,omitempty"`
}

// PortfolioFindingsSummary aggregates severity and actionability counts across matched findings.
type PortfolioFindingsSummary struct {
	Total       int `json:"total"`
	Critical    int `json:"critical"`
	High        int `json:"high"`
	Medium      int `json:"medium"`
	Low         int `json:"low"`
	Unknown     int `json:"unknown"`
	Fixable     int `json:"fixable"`
	KEV         int `json:"kev"`
	Unassessed  int `json:"unassessed"`
	NotAffected int `json:"not_affected"`
	// Exposure counts split matched findings by how the vulnerable package is
	// used: shipped at runtime, only in development/test/build, or unknown.
	ExposureRuntime     int `json:"exposure_runtime"`
	ExposureDevelopment int `json:"exposure_development"`
	ExposureUnknown     int `json:"exposure_unknown"`
	// Reachability counts split matched findings by callgraph/import evidence.
	ReachabilityReachable   int `json:"reachability_reachable"`
	ReachabilityImported    int `json:"reachability_imported"`
	ReachabilityUnreachable int `json:"reachability_unreachable"`
	ReachabilityUnknown     int `json:"reachability_unknown"`
	// Environment counts split matched findings by the deployment environments
	// of their project: production, staging, development, or no/unknown deployment.
	EnvironmentProduction  int `json:"environment_production"`
	EnvironmentStaging     int `json:"environment_staging"`
	EnvironmentDevelopment int `json:"environment_development"`
	EnvironmentUnknown     int `json:"environment_unknown"`
}

// PortfolioFindingsFilter configures server-side filtering and pagination across org findings.
type PortfolioFindingsFilter struct {
	ProjectID         *uuid.UUID
	Severities        []string
	Ecosystem         string
	FixableOnly       bool
	KEVOnly           bool
	UnassessedOnly    bool
	HasPR             *bool
	IncludeSuppressed bool
	RangeEvaluations  []string
	AssessmentStates  []string
	Source            string
	PackageName       string
	SourcePath        string
	Exposure          string
	Reachability      string
	Environment       string
	Sort              string
	Query             string
	Limit             int
	Offset            int
}

// PortfolioEcosystemStat summarizes latest-scan findings and vulnerable packages for one ecosystem.
type PortfolioEcosystemStat struct {
	Ecosystem string `json:"ecosystem"`
	Findings  int    `json:"findings"`
	Packages  int    `json:"packages"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Fixable   int    `json:"fixable"`
}

// PortfolioPackagesSummary aggregates facet and ecosystem counts across matched package targets.
type PortfolioPackagesSummary struct {
	Total           int                      `json:"total"`
	Critical        int                      `json:"critical"`
	High            int                      `json:"high"`
	Medium          int                      `json:"medium"`
	Low             int                      `json:"low"`
	Unknown         int                      `json:"unknown"`
	Fixable         int                      `json:"fixable"`
	KEV             int                      `json:"kev"`
	Unassessed      int                      `json:"unassessed"`
	TotalPackages   int                      `json:"total_packages"`
	FixablePackages int                      `json:"fixable_packages"`
	Ecosystems      []PortfolioEcosystemStat `json:"ecosystems"`

	ExposureRuntime         int `json:"exposure_runtime"`
	ExposureDevelopment     int `json:"exposure_development"`
	ExposureUnknown         int `json:"exposure_unknown"`
	ReachabilityReachable   int `json:"reachability_reachable"`
	ReachabilityImported    int `json:"reachability_imported"`
	ReachabilityUnreachable int `json:"reachability_unreachable"`
	ReachabilityUnknown     int `json:"reachability_unknown"`
	EnvironmentProduction   int `json:"environment_production"`
	EnvironmentStaging      int `json:"environment_staging"`
	EnvironmentDevelopment  int `json:"environment_development"`
	EnvironmentUnknown      int `json:"environment_unknown"`
}

// Pick the class, source and tier from the same strongest finding.
const reachOrder = `CASE reachability WHEN 'reachable' THEN 0 WHEN 'imported' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END,
	CASE reachability_tier WHEN 'runtime' THEN 0 WHEN 'symbol' THEN 1 ELSE 2 END, id`

// PortfolioPackageGroup represents one vulnerable package instance in a repository manifest,
// aggregated server-side across all latest-scan advisories so pagination scales cleanly.
type PortfolioPackageGroup struct {
	Key                string    `json:"key"`
	ProjectID          uuid.UUID `json:"project_id"`
	ProjectName        string    `json:"project_name"`
	Ecosystem          string    `json:"ecosystem"`
	PackageName        string    `json:"package_name"`
	PackageVersion     string    `json:"package_version"`
	PackagePURL        string    `json:"package_purl"`
	SourcePath         string    `json:"source_path"`
	Exposure           string    `json:"exposure"`
	Environments       []string  `json:"environments"`
	Production         bool      `json:"production"`
	Reachability       string    `json:"reachability"`
	ReachabilitySource string    `json:"reachability_source"`
	ReachabilityTier   string    `json:"reachability_tier"`
	FindingCount       int       `json:"finding_count"`
	Critical           int       `json:"critical"`
	High               int       `json:"high"`
	Medium             int       `json:"medium"`
	Low                int       `json:"low"`
	Unknown            int       `json:"unknown"`
	FixableCount       int       `json:"fixable_count"`
	UnassessedCount    int       `json:"unassessed_count"`
	MaxSeverity        string    `json:"max_severity"`
	EffectiveSeverity  string    `json:"effective_severity"`
	KEVExploited       bool      `json:"kev_exploited"`
	MaxEPSS            *float64  `json:"max_epss"`
	VulnerabilityIDs   []string  `json:"vulnerability_ids"`
	SourceKeys         []string  `json:"source_keys"`
	SuggestedVersion   string    `json:"suggested_version"`
	// CanTryPR is a scan-based candidate, not a guarantee of a valid patch.
	CanTryPR        bool      `json:"can_try_pr"`
	PRBlocker       string    `json:"pr_blocker"`
	CanTrackIssue   bool      `json:"can_track_issue"`
	CanPlanUpdate   bool      `json:"can_plan_update"`
	OpenPRURL       string    `json:"open_pr_url"`
	OpenPRNumber    int       `json:"open_pr_number"`
	OpenIssueURL    string    `json:"open_issue_url"`
	OpenIssueNumber int       `json:"open_issue_number"`
	FinishedAt      time.Time `json:"finished_at"`
}

// PortfolioAdvisoryGroup aggregates one vulnerability advisory across all affected
// repositories and packages in the organization.
type PortfolioAdvisoryGroup struct {
	VulnerabilityID   string      `json:"vulnerability_id"`
	Aliases           []string    `json:"aliases"`
	Summary           string      `json:"summary"`
	Severity          string      `json:"severity"`
	EffectiveSeverity string      `json:"effective_severity"`
	KEVExploited      bool        `json:"kev_exploited"`
	MaxEPSS           *float64    `json:"max_epss"`
	FindingCount      int         `json:"finding_count"`
	FixableCount      int         `json:"fixable_count"`
	UnassessedCount   int         `json:"unassessed_count"`
	ProjectCount      int         `json:"project_count"`
	PackageCount      int         `json:"package_count"`
	ProjectIDs        []uuid.UUID `json:"project_ids"`
	ProjectNames      []string    `json:"project_names"`
	PackageNames      []string    `json:"package_names"`
	Ecosystems        []string    `json:"ecosystems"`
	SourceKeys        []string    `json:"source_keys"`
	OpenPRCount       int         `json:"open_pr_count"`
	OpenIssueCount    int         `json:"open_issue_count"`
	FinishedAt        time.Time   `json:"finished_at"`
}

func normalizedEcosystemSQLExpr(col string) string {
	return fmt.Sprintf(`CASE lower(trim(COALESCE(%s, ''))) WHEN 'go' THEN 'golang' WHEN 'rubygems' THEN 'gem' WHEN 'crates.io' THEN 'cargo' WHEN 'packagist' THEN 'composer' WHEN '' THEN 'unknown' ELSE lower(trim(%s)) END`, col, col)
}

func severityFromRank(rank int) string {
	switch rank {
	case 5:
		return "CRITICAL"
	case 4:
		return "HIGH"
	case 3:
		return "MEDIUM"
	case 2:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

type portfolioCTEQuery struct {
	cte  string
	args []any
}

// Exposure classes for a finding's vulnerable package.
const (
	ExposureRuntime     = "runtime"
	ExposureDevelopment = "development"
	ExposureUnknown     = "unknown"
)

// exposureSQLExpr classifies the dependency groups of a finding's scan package
// (alias sp). Optional and peer dependencies install alongside runtime code, so
// they count as runtime. A package is development only when every group it
// carries is development, test, or build. No groups, or an "unknown" group,
// stays unknown rather than being guessed either way.
const exposureSQLExpr = `CASE
					WHEN COALESCE(sp.dependency_groups, '{}'::text[]) && ARRAY['runtime','prod','optional','peer']::text[] THEN 'runtime'
					WHEN cardinality(COALESCE(sp.dependency_groups, '{}'::text[])) > 0
						AND sp.dependency_groups <@ ARRAY['development','dev','test','build']::text[] THEN 'development'
					ELSE 'unknown'
				END`

// Informational notices stay visible, but cannot define a security upgrade.
const fixAvailableSQL = `severity_source <> '` + evidence.SeverityInformational + `' AND cardinality(fixed_versions) > 0`

// suppressedFindingSQL marks a finding that is not an active open finding:
// its independent OSV range verdict refutes the installed version or an active
// assessment marks it not_affected/fixed. Raw scan evidence still preserves
// the finding; portfolio views exclude it unless include_suppressed is set.
const suppressedFindingSQL = `(f.range_evaluation IN ('` + evidence.RangeNotAffectedSemver + `', '` + evidence.RangeNotAffectedEcosystem + `') OR COALESCE(fa.state, '') IN ('not_affected', 'fixed'))`

// FindingSuppressed reports whether a recorded finding is suppressed from the
// active portfolio by an independent not-affected range verdict or a live
// not_affected/fixed assessment.
func FindingSuppressed(rangeEvaluation, assessmentState string) bool {
	if evidence.NotAffectedRangeEvaluation(strings.TrimSpace(rangeEvaluation)) {
		return true
	}
	switch strings.TrimSpace(assessmentState) {
	case "not_affected", "fixed":
		return true
	default:
		return false
	}
}

type portfolioCTEOpts struct {
	includeEco        bool
	includeSev        bool
	includeCWEs       bool
	includeWideCols   bool
	includeAutomation bool
}

func portfolioSevNorms(severities []string) []string {
	norms := make([]string, 0, len(severities))
	for _, sev := range severities {
		upper := strings.ToUpper(strings.TrimSpace(sev))
		if upper == "MODERATE" {
			upper = "MEDIUM"
		}
		if upper != "" {
			norms = append(norms, upper)
		}
	}
	return norms
}

func (s *Store) buildPortfolioFindingsCTE(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter, asOf int64, includeEco, includeSev bool) portfolioCTEQuery {
	return s.buildPortfolioFindingsCTEWithOpts(ctx, orgID, filter, asOf, portfolioCTEOpts{
		includeEco:        includeEco,
		includeSev:        includeSev,
		includeCWEs:       true,
		includeWideCols:   true,
		includeAutomation: true,
	})
}

func (s *Store) buildPortfolioFindingsCTEWithOpts(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter, asOf int64, opts portfolioCTEOpts) portfolioCTEQuery {
	where := "f.org_id=$1"
	args := []any{orgID, asOf}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "l.project_id", where, args)
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND l.project_id=$%d", len(args))
	} else {
		where += " AND p.status = 'active' AND NOT p.hidden"
	}

	needTextCols := opts.includeWideCols || strings.TrimSpace(filter.Query) != ""
	needAutomation := opts.includeAutomation || filter.HasPR != nil

	contextConds := []string{"1=1"}
	if filter.FixableOnly {
		contextConds = append(contextConds, fixAvailableSQL)
	}
	if filter.KEVOnly {
		contextConds = append(contextConds, "base.kev_exploited")
	}
	if filter.UnassessedOnly {
		contextConds = append(contextConds, "base.assessment_state = ''")
	}
	if len(filter.RangeEvaluations) > 0 {
		args = append(args, filter.RangeEvaluations)
		contextConds = append(contextConds, fmt.Sprintf("base.range_evaluation = ANY($%d)", len(args)))
	}
	if len(filter.AssessmentStates) > 0 {
		args = append(args, filter.AssessmentStates)
		contextConds = append(contextConds, fmt.Sprintf("base.assessment_state = ANY($%d)", len(args)))
	}
	if filter.HasPR != nil {
		if *filter.HasPR {
			contextConds = append(contextConds, "base.open_pr_url <> ''")
		} else {
			contextConds = append(contextConds, "base.open_pr_url = ''")
		}
	}
	if srcKey := strings.TrimSpace(filter.Source); srcKey != "" {
		args = append(args, srcKey)
		contextConds = append(contextConds, fmt.Sprintf("$%d = ANY(base.source_keys)", len(args)))
	}
	if pkg := strings.TrimSpace(filter.PackageName); pkg != "" {
		args = append(args, pkg)
		contextConds = append(contextConds, fmt.Sprintf("base.package_name=$%d", len(args)))
	}
	if sp := strings.TrimSpace(filter.SourcePath); sp != "" {
		args = append(args, sp)
		contextConds = append(contextConds, fmt.Sprintf("base.source_path=$%d", len(args)))
	}
	if exposure := strings.TrimSpace(filter.Exposure); exposure != "" {
		args = append(args, exposure)
		contextConds = append(contextConds, fmt.Sprintf("base.exposure=$%d", len(args)))
	}
	if reach := strings.ToLower(strings.TrimSpace(filter.Reachability)); reach != "" {
		args = append(args, reach)
		contextConds = append(contextConds, fmt.Sprintf("base.reachability=$%d", len(args)))
	}
	if env := strings.ToLower(strings.TrimSpace(filter.Environment)); env != "" {
		args = append(args, env)
		if env == "unknown" {
			// "unknown" matches projects with an explicit unknown deployment row
			// OR no extracted deployments at all (empty environments array).
			contextConds = append(contextConds, fmt.Sprintf("(cardinality(base.environments) = 0 OR $%d = ANY(base.environments))", len(args)))
		} else {
			contextConds = append(contextConds, fmt.Sprintf("$%d = ANY(base.environments)", len(args)))
		}
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		contextConds = append(contextConds, fmt.Sprintf(
			"(lower(base.vulnerability_id) LIKE $%d OR EXISTS (SELECT 1 FROM unnest(base.aliases) al WHERE lower(al) LIKE $%d) OR lower(base.package_name) LIKE $%d OR lower(base.repo_full_name) LIKE $%d OR lower(base.source_path) LIKE $%d OR lower(base.summary) LIKE $%d)",
			pos, pos, pos, pos, pos, pos))
	}

	ecoConds := []string{"1=1"}
	if opts.includeEco {
		if eco := normalizePortfolioEcosystemFilter(filter.Ecosystem); eco != "" {
			args = append(args, eco)
			ecoConds = append(ecoConds, fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("ecosystem"), len(args)))
		}
	}

	sevConds := []string{"1=1"}
	if opts.includeSev && len(filter.Severities) > 0 {
		if norms := portfolioSevNorms(filter.Severities); len(norms) > 0 {
			args = append(args, norms)
			sevConds = append(sevConds, fmt.Sprintf("CASE WHEN upper(severity)='MODERATE' THEN 'MEDIUM' WHEN upper(severity) IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN upper(severity) ELSE 'UNKNOWN' END = ANY($%d)", len(args)))
		}
	}

	visibleSQL := "NOT suppressed"
	if filter.IncludeSuppressed {
		visibleSQL = "true"
	}

	intelCWEsCTE := ""
	intelCWEsJoin := ""
	cwesCol := ""
	if opts.includeCWEs {
		intelCWEsCTE = `,
		intel_cwes AS (
			SELECT m.scan_finding_id, array_agg(DISTINCT cw ORDER BY cw) AS cwes
			FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id = m.scan_finding_id AND sf.org_id = $1
			JOIN latest l ON l.scan_run_id = sf.scan_run_id
			JOIN intelligence_items i ON i.id = m.intelligence_item_id
			CROSS JOIN LATERAL unnest(i.cwes) AS cw
			WHERE m.org_id = $1 AND cw <> ''
			GROUP BY m.scan_finding_id
		)`
		intelCWEsJoin = "\n\t\t\tLEFT JOIN intel_cwes ic ON ic.scan_finding_id = f.id"
		cwesCol = "\n\t\t\t\tCOALESCE(ic.cwes, '{}'::text[]) AS cwes,"
	}

	textCols := ""
	if needTextCols {
		textCols = "f.aliases, f.summary,"
	}

	wideCols := ""
	reachCols := effectiveReachSQL + ` AS reachability,
				CASE WHEN ` + expiredRuntimeSQL + ` THEN f.source_provenance #>> '{runtime_observation,static_source}' ELSE f.reachability_source END AS reachability_source,
				CASE WHEN ` + expiredRuntimeSQL + ` THEN f.source_provenance #>> '{runtime_observation,static_tier}' ELSE f.reachability_tier END AS reachability_tier`
	if opts.includeWideCols {
		reachCols = reachabilityCols
		wideCols = `
				COALESCE(sp.dependency_groups, '{}'::text[]) AS dependency_groups,
				fa.expires_at AS assessment_expires_at,`
	}

	openAutoCTE := ""
	openAutoCols := `
				''::text AS open_pr_url,
				0::int AS open_pr_number,
				''::text AS open_issue_url,
				0::int AS open_issue_number`
	openAutoJoins := ""
	if needAutomation {
		openAutoCTE = `,
		open_auto AS MATERIALIZED (
			SELECT project_id, kind, package_name, source_path, vulnerability_ids, external_url, external_number, updated_at
			FROM github_automation_items
			WHERE org_id = $1 AND status = 'open'
		)`
		openAutoCols = `
				COALESCE(pr.external_url, '') AS open_pr_url,
				COALESCE(pr.external_number, 0) AS open_pr_number,
				COALESCE(iss.external_url, '') AS open_issue_url,
				COALESCE(iss.external_number, 0) AS open_issue_number`
		openAutoJoins = `
			LEFT JOIN LATERAL (
				SELECT ai.external_url, ai.external_number FROM open_auto ai
				WHERE ai.project_id = l.project_id AND ai.kind = 'pull_request'
					AND ((ai.package_name = f.package_name AND ai.source_path = f.source_path) OR f.vulnerability_id = ANY(ai.vulnerability_ids))
				ORDER BY ai.updated_at DESC LIMIT 1
			) pr ON true
			LEFT JOIN LATERAL (
				SELECT ai.external_url, ai.external_number FROM open_auto ai
				WHERE ai.project_id = l.project_id AND ai.kind = 'issue'
					AND ((ai.package_name = f.package_name AND (ai.source_path = '' OR ai.source_path = f.source_path)) OR f.vulnerability_id = ANY(ai.vulnerability_ids))
				ORDER BY ai.updated_at DESC LIMIT 1
			) iss ON true`
	}

	cte := `
		WITH latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id, e.finished_at
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		),
		latest_pkgs AS (
			SELECT sp.scan_run_id, sp.purl, sp.source_path, sp.dependency_groups
			FROM scan_packages sp
			JOIN latest l ON l.scan_run_id = sp.scan_run_id
			WHERE sp.org_id = $1
		),
		intel_agg AS (
			SELECT m.scan_finding_id,
				bool_or(i.kev_exploited) AS kev_exploited,
				max(i.epss_score) AS max_epss,
				COALESCE(array_agg(DISTINCT src.key ORDER BY src.key), '{}'::text[]) AS source_keys
			FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id = m.scan_finding_id AND sf.org_id = $1
			JOIN latest l ON l.scan_run_id = sf.scan_run_id
			JOIN intelligence_items i ON i.id=m.intelligence_item_id
			JOIN intelligence_sources src ON src.id=i.source_id
			WHERE m.org_id=$1
			GROUP BY m.scan_finding_id
		)` + intelCWEsCTE + `,
		active_assessments AS (
			SELECT DISTINCT ON (a.project_id, a.vulnerability_id, a.package_purl, a.source_path)
				a.project_id, a.vulnerability_id, a.package_purl, a.source_path, a.state, a.expires_at
			FROM finding_assessments a
			JOIN latest l ON l.project_id = a.project_id
			WHERE a.org_id = $1 AND (a.expires_at IS NULL OR a.expires_at > now())
			ORDER BY a.project_id, a.vulnerability_id, a.package_purl, a.source_path, a.updated_at DESC
		),
		proj_envs AS (
			SELECT project_id,
				array_agg(environment ORDER BY env_rank) AS environments,
				bool_or(environment = 'production') AS production
			FROM (
				SELECT DISTINCT d.project_id, d.environment,
					CASE d.environment WHEN 'production' THEN 0 WHEN 'staging' THEN 1 WHEN 'development' THEN 2 ELSE 3 END AS env_rank
				FROM deployments d
				WHERE d.org_id=$1
			) ranked
			GROUP BY project_id
		)` + openAutoCTE + `,
		base AS (
			SELECT f.id, l.project_id, p.repo_full_name, f.scan_run_id,
				f.vulnerability_id, ` + textCols + ` upper(f.severity) AS severity, f.severity_source, ` + reachCols + `,
				f.fixed_versions, f.range_evaluation, f.package_purl, f.package_name,
				f.package_version, ` + normalizedEcosystemSQLExpr("f.ecosystem") + ` AS ecosystem, f.source_path, l.finished_at,
				(p.provider = 'github' AND NOT p.archived AND p.status = 'active') AS github_automation_available,
				(COALESCE(gap.disclosure, 'auto') = 'public' OR
					(p.private AND COALESCE(gap.disclosure, 'auto') = 'auto')) AS public_disclosure,` + wideCols + `
				` + exposureSQLExpr + ` AS exposure,
				COALESCE(pe.environments, '{}'::text[]) AS environments,
				COALESCE(pe.production, false) AS production,
				COALESCE(ia.kev_exploited, false) AS kev_exploited,
				ia.max_epss,
				COALESCE(ia.source_keys, '{}'::text[]) AS source_keys,` + cwesCol + `
				` + suppressedFindingSQL + ` AS suppressed,
				COALESCE(fa.state, '') AS assessment_state,` + openAutoCols + `
			FROM scan_findings f
			CROSS JOIN (SELECT $2::bigint AS as_of) evidence_clock
			JOIN latest l ON l.scan_run_id = f.scan_run_id
			JOIN projects p ON p.id = l.project_id
			LEFT JOIN github_automation_policies gap ON gap.org_id = p.org_id AND gap.project_id = p.id
			LEFT JOIN latest_pkgs sp ON sp.scan_run_id = f.scan_run_id AND sp.purl = f.package_purl AND sp.source_path = f.source_path
			LEFT JOIN proj_envs pe ON pe.project_id = l.project_id
			LEFT JOIN intel_agg ia ON ia.scan_finding_id = f.id` + intelCWEsJoin + `
			LEFT JOIN active_assessments fa ON fa.project_id = l.project_id
				AND fa.vulnerability_id = f.vulnerability_id
				AND fa.package_purl = f.package_purl
				AND fa.source_path = f.source_path` + openAutoJoins + `
			WHERE ` + where + `
		),
		all_scoped AS (
			SELECT * FROM base WHERE ` + strings.Join(contextConds, " AND ") + `
		),
		scoped AS (
			SELECT * FROM all_scoped WHERE ` + visibleSQL + `
		),
		eco_scoped AS (
			SELECT * FROM scoped WHERE ` + strings.Join(ecoConds, " AND ") + `
		),
		filtered AS (
			SELECT * FROM eco_scoped WHERE ` + strings.Join(sevConds, " AND ") + `
		),
		suppressed_matched AS (
			SELECT * FROM all_scoped WHERE suppressed AND ` + strings.Join(append(append([]string{}, ecoConds...), sevConds...), " AND ") + `
		)`

	return portfolioCTEQuery{cte: cte, args: args}
}

func flattenUniqueStrings(raw json.RawMessage) []string {
	var nested [][]string
	if len(raw) == 0 || json.Unmarshal(raw, &nested) != nil {
		return []string{}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, list := range nested {
		for _, v := range list {
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out
}

// PortfolioFindings queries latest-scan dependency findings across all visible projects
// ordered by exploitation signal (KEV), severity rank, EPSS, and fixability.
func (s *Store) PortfolioFindings(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]PortfolioFinding, PortfolioFindingsSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	} else if limit > 5000 {
		limit = 5000
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	const sevRankExpr = `CASE upper(severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END`
	const envRankExpr = `CASE WHEN 'production' = ANY(environments) THEN 0 WHEN 'staging' = ANY(environments) THEN 1 WHEN 'development' = ANY(environments) THEN 2 ELSE 3 END`
	var orderExpr string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "risk":
		orderExpr = "kev_exploited DESC, " + sevRankExpr + " DESC, max_epss DESC NULLS LAST, (" + fixAvailableSQL + ") DESC, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	case "epss":
		orderExpr = "max_epss DESC NULLS LAST, kev_exploited DESC, " + sevRankExpr + " DESC, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	case "severity":
		orderExpr = sevRankExpr + " DESC, kev_exploited DESC, max_epss DESC NULLS LAST, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	case "package":
		orderExpr = "package_name ASC, repo_full_name ASC, vulnerability_id ASC"
	case "repo":
		orderExpr = "repo_full_name ASC, " + sevRankExpr + " DESC, package_name ASC, vulnerability_id ASC"
	case "environment":
		orderExpr = "production DESC, " + envRankExpr + " ASC, " + sevRankExpr + " DESC, kev_exploited DESC, repo_full_name ASC, package_name ASC, vulnerability_id ASC"
	default:
		return nil, PortfolioFindingsSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	built := s.buildPortfolioFindingsCTE(ctx, orgID, filter, time.Now().Unix(), true, true)
	var (
		summary  PortfolioFindingsSummary
		out      = []PortfolioFinding{}
		sumErr   error
		pageErr  error
		ownerErr error
		wg       sync.WaitGroup
	)
	wg.Add(2)

	go func() {
		defer wg.Done()
		sumErr = s.pool.QueryRow(ctx, built.cte+`
			SELECT
				COUNT(*)::int,
				COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int,
				COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int,
				COUNT(*) FILTER (WHERE upper(severity) IN ('MEDIUM','MODERATE'))::int,
				COUNT(*) FILTER (WHERE upper(severity)='LOW')::int,
				COUNT(*) FILTER (WHERE upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int,
				COUNT(*) FILTER (WHERE `+fixAvailableSQL+`)::int,
				COUNT(*) FILTER (WHERE kev_exploited)::int,
				COUNT(*) FILTER (WHERE assessment_state = '')::int,
				COUNT(*) FILTER (WHERE exposure='runtime')::int,
				COUNT(*) FILTER (WHERE exposure='development')::int,
				COUNT(*) FILTER (WHERE exposure='unknown')::int,
				COUNT(*) FILTER (WHERE reachability='reachable')::int,
				COUNT(*) FILTER (WHERE reachability='imported')::int,
				COUNT(*) FILTER (WHERE reachability='unreachable')::int,
				COUNT(*) FILTER (WHERE reachability NOT IN ('reachable','imported','unreachable'))::int,
				COUNT(*) FILTER (WHERE 'production' = ANY(environments))::int,
				COUNT(*) FILTER (WHERE 'staging' = ANY(environments) AND NOT 'production' = ANY(environments))::int,
				COUNT(*) FILTER (WHERE 'development' = ANY(environments) AND NOT 'production' = ANY(environments) AND NOT 'staging' = ANY(environments))::int,
				COUNT(*) FILTER (WHERE NOT 'production' = ANY(environments) AND NOT 'staging' = ANY(environments) AND NOT 'development' = ANY(environments))::int,
				(SELECT count(*)::int FROM suppressed_matched)
			FROM filtered`, built.args...).Scan(
			&summary.Total, &summary.Critical, &summary.High, &summary.Medium,
			&summary.Low, &summary.Unknown, &summary.Fixable, &summary.KEV, &summary.Unassessed,
			&summary.ExposureRuntime, &summary.ExposureDevelopment, &summary.ExposureUnknown,
			&summary.ReachabilityReachable, &summary.ReachabilityImported, &summary.ReachabilityUnreachable, &summary.ReachabilityUnknown,
			&summary.EnvironmentProduction, &summary.EnvironmentStaging, &summary.EnvironmentDevelopment, &summary.EnvironmentUnknown,
			&summary.NotAffected)
	}()

	go func() {
		defer wg.Done()
		queryArgs := append(append([]any(nil), built.args...), limit, offset)
		limitPos := len(queryArgs) - 1
		offsetPos := len(queryArgs)
		rows, err := s.pool.Query(ctx, built.cte+`
			SELECT id, project_id, repo_full_name, scan_run_id, vulnerability_id, aliases, summary, severity, severity_source,
				fixed_versions, range_evaluation, reachability, reachability_source, finding_kind, reachability_tier, source_provenance,
				package_purl, package_name, package_version, ecosystem, source_path,
				dependency_groups, exposure, environments, production,
				finished_at, kev_exploited, max_epss, source_keys, cwes, assessment_state, assessment_expires_at, open_pr_url, open_pr_number, open_issue_url, open_issue_number
			FROM filtered
			ORDER BY `+orderExpr+`
			LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
		if err != nil {
			pageErr = err
			return
		}
		defer rows.Close()
		list := []PortfolioFinding{}
		for rows.Next() {
			var row PortfolioFinding
			var provenance []byte
			if err := rows.Scan(
				&row.ID, &row.ProjectID, &row.ProjectName, &row.ScanRunID,
				&row.VulnerabilityID, &row.Aliases, &row.Summary, &row.Severity, &row.SeveritySource,
				&row.FixedVersions, &row.RangeEvaluation, &row.Reachability, &row.ReachabilitySource,
				&row.FindingKind, &row.ReachabilityTier, &provenance, &row.PackagePURL,
				&row.PackageName, &row.PackageVersion, &row.Ecosystem, &row.SourcePath,
				&row.DependencyGroups, &row.Exposure, &row.Environments, &row.Production,
				&row.FinishedAt, &row.KEVExploited, &row.MaxEPSS, &row.SourceKeys, &row.CWEs, &row.AssessmentState, &row.AssessmentExpiresAt,
				&row.OpenPRURL, &row.OpenPRNumber, &row.OpenIssueURL, &row.OpenIssueNumber,
			); err != nil {
				pageErr = err
				return
			}
			row.Aliases = nonNil(row.Aliases)
			row.FixedVersions = nonNil(row.FixedVersions)
			row.SourceKeys = nonNil(row.SourceKeys)
			row.CWEs = nonNil(row.CWEs)
			row.DependencyGroups = nonNil(row.DependencyGroups)
			row.Environments = nonNil(row.Environments)
			row.FindingKind = risk.NormalizeFindingKind(row.FindingKind)
			row.ReachabilityTier = risk.NormalizeReachabilityTier(row.ReachabilityTier)
			row.SourceProvenance = map[string]any{}
			if len(provenance) > 0 {
				_ = json.Unmarshal(provenance, &row.SourceProvenance)
				if row.SourceProvenance == nil {
					row.SourceProvenance = map[string]any{}
				}
			}
			row.Active = !FindingSuppressed(row.RangeEvaluation, row.AssessmentState)
			row.Fingerprint = FindingFingerprint(row.PackagePURL, row.VulnerabilityID, row.SourcePath)
			row.EvidenceQuality = EvidenceQualityForPortfolioFinding(row)
			list = append(list, row)
		}
		if err := rows.Err(); err != nil {
			pageErr = err
			return
		}
		if len(list) > 0 {
			resolver, err := s.NewOwnerResolver(ctx, orgID)
			if err != nil {
				ownerErr = err
				return
			}
			for i := range list {
				list[i].Owner = resolver.Owner(list[i].ProjectID, list[i].SourcePath)
			}
		}
		out = list
	}()

	wg.Wait()
	if sumErr != nil {
		return nil, PortfolioFindingsSummary{}, 0, sumErr
	}
	if pageErr != nil {
		return nil, PortfolioFindingsSummary{}, 0, pageErr
	}
	if ownerErr != nil {
		return nil, PortfolioFindingsSummary{}, 0, ownerErr
	}
	return out, summary, summary.Total, nil
}

func (s *Store) withReadWorkMem(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL work_mem = '32MB'"); err != nil {
		return err
	}
	return fn(tx)
}

// PortfolioPackages aggregates latest-scan findings per vulnerable package manifest
// instance server-side and computes non-downgrading upgrade targets across all advisories.
// Summary and page rows share one materialized CTE execution.
func (s *Store) PortfolioPackages(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]PortfolioPackageGroup, PortfolioPackagesSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var orderExpr string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "risk":
		orderExpr = "kev_exploited DESC, max_rank DESC, max_epss DESC NULLS LAST, finding_count DESC, repo_full_name ASC, package_name ASC, package_version DESC, source_path ASC, package_purl ASC"
	case "impact":
		orderExpr = "finding_count DESC, max_rank DESC, max_epss DESC NULLS LAST, repo_full_name ASC, package_name ASC, package_version DESC, source_path ASC, package_purl ASC"
	case "epss":
		orderExpr = "max_epss DESC NULLS LAST, kev_exploited DESC, max_rank DESC, finding_count DESC, repo_full_name ASC, package_name ASC, package_version DESC, source_path ASC, package_purl ASC"
	case "package":
		orderExpr = "package_name ASC, repo_full_name ASC, source_path ASC, package_version DESC, package_purl ASC"
	case "environment":
		orderExpr = "production DESC, CASE WHEN 'production' = ANY(environments) THEN 0 WHEN 'staging' = ANY(environments) THEN 1 WHEN 'development' = ANY(environments) THEN 2 ELSE 3 END ASC, max_rank DESC, kev_exploited DESC, repo_full_name ASC, package_name ASC, package_version DESC, source_path ASC, package_purl ASC"
	default:
		return nil, PortfolioPackagesSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	built := s.buildPortfolioFindingsCTEWithOpts(ctx, orgID, filter, time.Now().Unix(), portfolioCTEOpts{
		includeEco:        false,
		includeSev:        false,
		includeCWEs:       false,
		includeWideCols:   false,
		includeAutomation: filter.HasPR != nil,
	})
	args := append([]any(nil), built.args...)
	ecoCond := "true"
	ecoCondF := "true"
	if eco := normalizePortfolioEcosystemFilter(filter.Ecosystem); eco != "" {
		args = append(args, eco)
		ecoCond = fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("ecosystem"), len(args))
		ecoCondF = fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("f.ecosystem"), len(args))
	}
	sevCond := "true"
	sevCondF := "true"
	if len(filter.Severities) > 0 {
		if norms := portfolioSevNorms(filter.Severities); len(norms) > 0 {
			args = append(args, norms)
			sevCond = fmt.Sprintf("CASE WHEN upper(severity)='MODERATE' THEN 'MEDIUM' WHEN upper(severity) IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN upper(severity) ELSE 'UNKNOWN' END = ANY($%d)", len(args))
			sevCondF = fmt.Sprintf("CASE WHEN upper(f.severity)='MODERATE' THEN 'MEDIUM' WHEN upper(f.severity) IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN upper(f.severity) ELSE 'UNKNOWN' END = ANY($%d)", len(args))
		}
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)

	pkgAutomationSelect := `
				pk.open_pr_url, pk.open_pr_number, pk.open_issue_url, pk.open_issue_number`
	pkgAutomationJoin := ""
	if filter.HasPR == nil {
		pkgAutomationSelect = `
				COALESCE(pr.external_url, '') AS open_pr_url,
				COALESCE(pr.external_number, 0)::int AS open_pr_number,
				COALESCE(iss.external_url, '') AS open_issue_url,
				COALESCE(iss.external_number, 0)::int AS open_issue_number`
		pkgAutomationJoin = `
			LEFT JOIN LATERAL (
				SELECT ai.external_url, ai.external_number FROM github_automation_items ai
				WHERE ai.org_id = $1 AND ai.project_id = pk.project_id AND ai.status = 'open' AND ai.kind = 'pull_request'
					AND ((ai.package_name = pk.package_name AND ai.source_path = pk.source_path) OR ai.vulnerability_ids && d.vulnerability_ids)
				ORDER BY ai.updated_at DESC LIMIT 1
			) pr ON true
			LEFT JOIN LATERAL (
				SELECT ai.external_url, ai.external_number FROM github_automation_items ai
				WHERE ai.org_id = $1 AND ai.project_id = pk.project_id AND ai.status = 'open' AND ai.kind = 'issue'
					AND ((ai.package_name = pk.package_name AND (ai.source_path = '' OR ai.source_path = pk.source_path)) OR ai.vulnerability_ids && d.vulnerability_ids)
				ORDER BY ai.updated_at DESC LIMIT 1
			) iss ON true`
	}

	query := built.cte + `,
		scoped_mat AS MATERIALIZED (SELECT * FROM scoped),
		eco_pkg_keys AS (
			SELECT project_id, ecosystem, package_name, package_version, package_purl, source_path,
				bool_or(` + fixAvailableSQL + `) AS has_fix
			FROM scoped_mat
			WHERE ` + ecoCond + `
			GROUP BY project_id, ecosystem, package_name, package_version, package_purl, source_path
		),
		eco_stats AS (
			SELECT ecosystem,
				SUM(cnt)::int AS findings,
				COUNT(*)::int AS packages,
				SUM(crit)::int AS critical,
				SUM(high)::int AS high,
				SUM(fix)::int AS fixable
			FROM (
				SELECT ecosystem, project_id, package_name, package_version, package_purl, source_path,
					COUNT(*)::int AS cnt,
					COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int AS crit,
					COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int AS high,
					COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fix
				FROM scoped_mat
				WHERE ` + sevCond + `
				GROUP BY ecosystem, project_id, package_name, package_version, package_purl, source_path
			) g
			GROUP BY ecosystem
		),
		summary_doc AS (
			SELECT jsonb_build_object(
				'total', COUNT(*) FILTER (WHERE ` + ecoCond + `)::int,
				'critical', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity)='CRITICAL')::int,
				'high', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity)='HIGH')::int,
				'medium', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity) IN ('MEDIUM','MODERATE'))::int,
				'low', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity)='LOW')::int,
				'unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int,
				'fixable', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND ` + fixAvailableSQL + `)::int,
				'kev', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND kev_exploited)::int,
				'unassessed', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND assessment_state = '')::int,
				'total_packages', (SELECT COUNT(*)::int FROM eco_pkg_keys),
				'fixable_packages', (SELECT COUNT(*) FILTER (WHERE has_fix)::int FROM eco_pkg_keys),
				'exposure_runtime', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND exposure='runtime')::int,
				'exposure_development', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND exposure='development')::int,
				'exposure_unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND exposure='unknown')::int,
				'reachability_reachable', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability='reachable')::int,
				'reachability_imported', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability='imported')::int,
				'reachability_unreachable', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability='unreachable')::int,
				'reachability_unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability NOT IN ('reachable','imported','unreachable'))::int,
				'environment_production', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND 'production' = ANY(environments))::int,
				'environment_staging', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND 'staging' = ANY(environments) AND NOT 'production' = ANY(environments))::int,
				'environment_development', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND 'development' = ANY(environments) AND NOT 'production' = ANY(environments) AND NOT 'staging' = ANY(environments))::int,
				'environment_unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND NOT 'production' = ANY(environments) AND NOT 'staging' = ANY(environments) AND NOT 'development' = ANY(environments))::int,
				'ecosystems', COALESCE((
					SELECT jsonb_agg(jsonb_build_object(
						'ecosystem', ecosystem,
						'findings', findings,
						'packages', packages,
						'critical', critical,
						'high', high,
						'fixable', fixable
					) ORDER BY findings DESC, ecosystem ASC)
					FROM eco_stats
				), '[]'::jsonb)
			) AS doc
			FROM scoped_mat
		),
		pkg_groups AS MATERIALIZED (
			SELECT
				project_id,
				repo_full_name,
				ecosystem,
				package_name,
				package_version,
				package_purl,
				source_path,
				COUNT(*)::int AS finding_count,
				COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int AS critical,
				COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int AS high,
				COUNT(*) FILTER (WHERE upper(severity) IN ('MEDIUM','MODERATE'))::int AS medium,
				COUNT(*) FILTER (WHERE upper(severity)='LOW')::int AS low,
				COUNT(*) FILTER (WHERE upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int AS unknown,
				COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fixable_count,
				COUNT(*) FILTER (WHERE assessment_state = '')::int AS unassessed_count,
				max(CASE upper(severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_rank,
				bool_or(kev_exploited) AS kev_exploited,
				max(max_epss) AS max_epss,
				bool_or(github_automation_available) AS github_automation_available,
				bool_or(github_automation_available AND public_disclosure) AS can_track_issue,
				max(open_pr_url) AS open_pr_url,
				max(open_pr_number)::int AS open_pr_number,
				max(open_issue_url) AS open_issue_url,
				max(open_issue_number)::int AS open_issue_number,
				max(finished_at) AS finished_at,
				max(exposure) AS exposure,
				environments,
				production
			FROM scoped_mat
			WHERE (` + ecoCond + `) AND (` + sevCond + `)
			GROUP BY project_id, repo_full_name, ecosystem, package_name, package_version, package_purl, source_path, environments, production
		),
		paged_keys AS MATERIALIZED (
			SELECT *, ROW_NUMBER() OVER (ORDER BY ` + orderExpr + `) AS ord
			FROM pkg_groups
			ORDER BY ` + orderExpr + `
			LIMIT $` + fmt.Sprint(limitPos) + ` OFFSET $` + fmt.Sprint(offsetPos) + `
		),
		paged_details AS (
			SELECT pk.ord,
				array_agg(DISTINCT f.vulnerability_id ORDER BY f.vulnerability_id) AS vulnerability_ids,
				COALESCE(jsonb_agg(to_jsonb(f.fixed_versions)) FILTER (WHERE ` + fixAvailableSQL + `), '[]'::jsonb) AS fixed_per_finding,
				jsonb_agg(to_jsonb(f.source_keys)) AS sources_raw,
				(array_agg(f.reachability ORDER BY ` + reachOrder + `))[1] AS reachability,
				(array_agg(f.reachability_source ORDER BY ` + reachOrder + `))[1] AS reachability_source,
				(array_agg(f.reachability_tier ORDER BY ` + reachOrder + `))[1] AS reachability_tier
			FROM scoped_mat f
			JOIN paged_keys pk
				ON f.project_id = pk.project_id
				AND f.ecosystem = pk.ecosystem
				AND f.package_name = pk.package_name
				AND f.package_version = pk.package_version
				AND f.package_purl = pk.package_purl
				AND f.source_path = pk.source_path
			WHERE (` + ecoCondF + `) AND (` + sevCondF + `)
			GROUP BY pk.ord
		),
		paged AS (
			SELECT pk.ord, pk.project_id, pk.repo_full_name, pk.ecosystem, pk.package_name, pk.package_version, pk.package_purl, pk.source_path,
				pk.finding_count, pk.critical, pk.high, pk.medium, pk.low, pk.unknown, pk.fixable_count, pk.unassessed_count,
				pk.max_rank, pk.kev_exploited, pk.max_epss, pk.github_automation_available, pk.can_track_issue,` + pkgAutomationSelect + `,
				pk.finished_at, pk.exposure, pk.environments, pk.production,
				d.vulnerability_ids, d.fixed_per_finding, d.sources_raw,
				d.reachability, d.reachability_source, d.reachability_tier
			FROM paged_keys pk
			JOIN paged_details d ON d.ord = pk.ord` + pkgAutomationJoin + `
		)
		SELECT 0 AS ord, 'summary' AS kind,
			jsonb_build_object(
				'summary', (SELECT doc FROM summary_doc),
				'total', (SELECT COUNT(*)::int FROM pkg_groups)
			) AS payload
		UNION ALL
		SELECT p.ord, 'group' AS kind, to_jsonb(p) AS payload FROM paged p
		ORDER BY ord`

	type rawPackageGroup struct {
		ProjectID                 uuid.UUID       `json:"project_id"`
		RepoFullName              string          `json:"repo_full_name"`
		Ecosystem                 string          `json:"ecosystem"`
		PackageName               string          `json:"package_name"`
		PackageVersion            string          `json:"package_version"`
		PackagePURL               string          `json:"package_purl"`
		SourcePath                string          `json:"source_path"`
		FindingCount              int             `json:"finding_count"`
		Critical                  int             `json:"critical"`
		High                      int             `json:"high"`
		Medium                    int             `json:"medium"`
		Low                       int             `json:"low"`
		Unknown                   int             `json:"unknown"`
		FixableCount              int             `json:"fixable_count"`
		UnassessedCount           int             `json:"unassessed_count"`
		MaxRank                   int             `json:"max_rank"`
		KEVExploited              bool            `json:"kev_exploited"`
		MaxEPSS                   *float64        `json:"max_epss"`
		VulnerabilityIDs          []string        `json:"vulnerability_ids"`
		FixedPerFinding           json.RawMessage `json:"fixed_per_finding"`
		GitHubAutomationAvailable bool            `json:"github_automation_available"`
		CanTrackIssue             bool            `json:"can_track_issue"`
		SourcesRaw                json.RawMessage `json:"sources_raw"`
		OpenPRURL                 string          `json:"open_pr_url"`
		OpenPRNumber              int             `json:"open_pr_number"`
		OpenIssueURL              string          `json:"open_issue_url"`
		OpenIssueNumber           int             `json:"open_issue_number"`
		FinishedAt                time.Time       `json:"finished_at"`
		Exposure                  string          `json:"exposure"`
		Environments              []string        `json:"environments"`
		Production                bool            `json:"production"`
		Reachability              string          `json:"reachability"`
		ReachabilitySource        string          `json:"reachability_source"`
		ReachabilityTier          string          `json:"reachability_tier"`
	}

	summary := PortfolioPackagesSummary{Ecosystems: []PortfolioEcosystemStat{}}
	out := []PortfolioPackageGroup{}
	totalGroups := 0
	err := s.withReadWorkMem(ctx, func(tx pgx.Tx) error {
		rows, qerr := tx.Query(ctx, query, queryArgs...)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var (
				ord  int
				kind string
				raw  []byte
			)
			if err := rows.Scan(&ord, &kind, &raw); err != nil {
				return err
			}
			switch kind {
			case "summary":
				var doc struct {
					Summary PortfolioPackagesSummary `json:"summary"`
					Total   int                      `json:"total"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					return fmt.Errorf("decode portfolio package summary: %w", err)
				}
				summary = doc.Summary
				if summary.Ecosystems == nil {
					summary.Ecosystems = []PortfolioEcosystemStat{}
				}
				totalGroups = doc.Total
			case "group":
				var rv rawPackageGroup
				if err := json.Unmarshal(raw, &rv); err != nil {
					return fmt.Errorf("decode portfolio package group: %w", err)
				}
				row := PortfolioPackageGroup{
					ProjectID:          rv.ProjectID,
					ProjectName:        rv.RepoFullName,
					Ecosystem:          rv.Ecosystem,
					PackageName:        rv.PackageName,
					PackageVersion:     rv.PackageVersion,
					PackagePURL:        rv.PackagePURL,
					SourcePath:         rv.SourcePath,
					Exposure:           rv.Exposure,
					Environments:       nonNil(rv.Environments),
					Production:         rv.Production,
					Reachability:       rv.Reachability,
					ReachabilitySource: rv.ReachabilitySource,
					ReachabilityTier:   rv.ReachabilityTier,
					FindingCount:       rv.FindingCount,
					Critical:           rv.Critical,
					High:               rv.High,
					Medium:             rv.Medium,
					Low:                rv.Low,
					Unknown:            rv.Unknown,
					FixableCount:       rv.FixableCount,
					UnassessedCount:    rv.UnassessedCount,
					MaxSeverity:        severityFromRank(rv.MaxRank),
					KEVExploited:       rv.KEVExploited,
					MaxEPSS:            rv.MaxEPSS,
					VulnerabilityIDs:   nonNil(rv.VulnerabilityIDs),
					SourceKeys:         flattenUniqueStrings(rv.SourcesRaw),
					CanTrackIssue:      rv.CanTrackIssue,
					OpenPRURL:          rv.OpenPRURL,
					OpenPRNumber:       rv.OpenPRNumber,
					OpenIssueURL:       rv.OpenIssueURL,
					OpenIssueNumber:    rv.OpenIssueNumber,
					FinishedAt:         rv.FinishedAt,
				}
				row.Key = fmt.Sprintf("%s|%s|%s|%s|%s", row.ProjectID.String(), row.Ecosystem, row.PackageName, row.PackageVersion, row.SourcePath)
				var perFinding [][]string
				if len(rv.FixedPerFinding) > 0 && json.Unmarshal(rv.FixedPerFinding, &perFinding) == nil {
					row.SuggestedVersion = remediation.SelectSafeFixedVersionForGroup(row.PackageVersion, perFinding)
				}
				switch {
				case !rv.GitHubAutomationAvailable:
					row.PRBlocker = "GitHub automation is unavailable for this repository"
				case row.SuggestedVersion == "":
					row.PRBlocker = "No security upgrade reported"
				case remediation.IsGoModuleSource(row.SourcePath) && row.PackageName == "stdlib":
					row.PRBlocker = "Upgrade the Go toolchain, including CI and build images"
				default:
					row.PRBlocker = remediation.PRBlocker(row.SourcePath)
				}
				row.CanTryPR = row.PRBlocker == ""
				row.CanPlanUpdate = rv.GitHubAutomationAvailable && row.SuggestedVersion != "" &&
					row.PRBlocker != "" && (!remediation.IsGoModuleSource(row.SourcePath) || row.PackageName != "stdlib")
				out = append(out, row)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}
	return out, summary, totalGroups, nil
}

// PortfolioAdvisories aggregates latest-scan findings by advisory identifier across
// all visible repositories so cross-repo vulnerability campaigns are actionable.
func (s *Store) PortfolioAdvisories(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]PortfolioAdvisoryGroup, PortfolioPackagesSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var orderExpr string
	switch strings.ToLower(strings.TrimSpace(filter.Sort)) {
	case "", "risk":
		orderExpr = "kev_exploited DESC, max_rank DESC, max_epss DESC NULLS LAST, project_count DESC, finding_count DESC, vulnerability_id ASC"
	case "repos":
		orderExpr = "project_count DESC, kev_exploited DESC, max_rank DESC, finding_count DESC, vulnerability_id ASC"
	case "packages":
		orderExpr = "package_count DESC, project_count DESC, max_rank DESC, vulnerability_id ASC"
	case "epss":
		orderExpr = "max_epss DESC NULLS LAST, kev_exploited DESC, max_rank DESC, project_count DESC, vulnerability_id ASC"
	case "advisory":
		orderExpr = "vulnerability_id ASC"
	case "environment":
		orderExpr = "production DESC, env_rank ASC, max_rank DESC, kev_exploited DESC, vulnerability_id ASC"
	default:
		return nil, PortfolioPackagesSummary{}, 0, fmt.Errorf("unsupported sort %q", filter.Sort)
	}

	asOf := time.Now().Unix()
	built := s.buildPortfolioFindingsCTEWithOpts(ctx, orgID, filter, asOf, portfolioCTEOpts{
		includeEco:        false,
		includeSev:        false,
		includeCWEs:       false,
		includeWideCols:   false,
		includeAutomation: filter.HasPR != nil,
	})
	args := append([]any(nil), built.args...)
	ecoCond := "true"
	ecoCondF := "true"
	if eco := normalizePortfolioEcosystemFilter(filter.Ecosystem); eco != "" {
		args = append(args, eco)
		ecoCond = fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("ecosystem"), len(args))
		ecoCondF = fmt.Sprintf("%s=$%d", normalizedEcosystemSQLExpr("f.ecosystem"), len(args))
	}
	sevCond := "true"
	sevCondF := "true"
	if len(filter.Severities) > 0 {
		if norms := portfolioSevNorms(filter.Severities); len(norms) > 0 {
			args = append(args, norms)
			sevCond = fmt.Sprintf("CASE WHEN upper(severity)='MODERATE' THEN 'MEDIUM' WHEN upper(severity) IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN upper(severity) ELSE 'UNKNOWN' END = ANY($%d)", len(args))
			sevCondF = fmt.Sprintf("CASE WHEN upper(f.severity)='MODERATE' THEN 'MEDIUM' WHEN upper(f.severity) IN ('CRITICAL','HIGH','MEDIUM','LOW') THEN upper(f.severity) ELSE 'UNKNOWN' END = ANY($%d)", len(args))
		}
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)

	advOpenPRCount := "COUNT(*) FILTER (WHERE f.open_pr_url <> '')::int AS open_pr_count"
	advOpenIssueCount := "COUNT(*) FILTER (WHERE f.open_issue_url <> '')::int AS open_issue_count"
	if filter.HasPR == nil {
		advOpenPRCount = `COUNT(*) FILTER (WHERE EXISTS (
				SELECT 1 FROM github_automation_items ai
				WHERE ai.org_id = $1 AND ai.project_id = f.project_id AND ai.status = 'open' AND ai.kind = 'pull_request'
					AND ((ai.package_name = f.package_name AND ai.source_path = f.source_path) OR f.vulnerability_id = ANY(ai.vulnerability_ids))
			))::int AS open_pr_count`
		advOpenIssueCount = `COUNT(*) FILTER (WHERE EXISTS (
				SELECT 1 FROM github_automation_items ai
				WHERE ai.org_id = $1 AND ai.project_id = f.project_id AND ai.status = 'open' AND ai.kind = 'issue'
					AND ((ai.package_name = f.package_name AND (ai.source_path = '' OR ai.source_path = f.source_path)) OR f.vulnerability_id = ANY(ai.vulnerability_ids))
			))::int AS open_issue_count`
	}

	groupedQuery := built.cte + `,
		scoped_mat AS MATERIALIZED (SELECT * FROM scoped),
		eco_pkg_keys AS (
			SELECT project_id, ecosystem, package_name, package_version, package_purl, source_path,
				bool_or(` + fixAvailableSQL + `) AS has_fix
			FROM scoped_mat
			WHERE ` + ecoCond + `
			GROUP BY project_id, ecosystem, package_name, package_version, package_purl, source_path
		),
		eco_stats AS (
			SELECT ecosystem,
				SUM(cnt)::int AS findings,
				COUNT(*)::int AS packages,
				SUM(crit)::int AS critical,
				SUM(high)::int AS high,
				SUM(fix)::int AS fixable
			FROM (
				SELECT ecosystem, project_id, package_name, package_version, package_purl, source_path,
					COUNT(*)::int AS cnt,
					COUNT(*) FILTER (WHERE upper(severity)='CRITICAL')::int AS crit,
					COUNT(*) FILTER (WHERE upper(severity)='HIGH')::int AS high,
					COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fix
				FROM scoped_mat
				WHERE ` + sevCond + `
				GROUP BY ecosystem, project_id, package_name, package_version, package_purl, source_path
			) g
			GROUP BY ecosystem
		),
		summary_doc AS (
			SELECT jsonb_build_object(
				'total', COUNT(*) FILTER (WHERE ` + ecoCond + `)::int,
				'critical', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity)='CRITICAL')::int,
				'high', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity)='HIGH')::int,
				'medium', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity) IN ('MEDIUM','MODERATE'))::int,
				'low', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity)='LOW')::int,
				'unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int,
				'fixable', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND ` + fixAvailableSQL + `)::int,
				'kev', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND kev_exploited)::int,
				'unassessed', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND assessment_state = '')::int,
				'total_packages', (SELECT COUNT(*)::int FROM eco_pkg_keys),
				'fixable_packages', (SELECT COUNT(*) FILTER (WHERE has_fix)::int FROM eco_pkg_keys),
				'exposure_runtime', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND exposure='runtime')::int,
				'exposure_development', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND exposure='development')::int,
				'exposure_unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND exposure='unknown')::int,
				'reachability_reachable', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability='reachable')::int,
				'reachability_imported', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability='imported')::int,
				'reachability_unreachable', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability='unreachable')::int,
				'reachability_unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND reachability NOT IN ('reachable','imported','unreachable'))::int,
				'environment_production', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND 'production' = ANY(environments))::int,
				'environment_staging', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND 'staging' = ANY(environments) AND NOT 'production' = ANY(environments))::int,
				'environment_development', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND 'development' = ANY(environments) AND NOT 'production' = ANY(environments) AND NOT 'staging' = ANY(environments))::int,
				'environment_unknown', COUNT(*) FILTER (WHERE ` + ecoCond + ` AND NOT 'production' = ANY(environments) AND NOT 'staging' = ANY(environments) AND NOT 'development' = ANY(environments))::int,
				'ecosystems', COALESCE((
					SELECT jsonb_agg(jsonb_build_object(
						'ecosystem', ecosystem,
						'findings', findings,
						'packages', packages,
						'critical', critical,
						'high', high,
						'fixable', fixable
					) ORDER BY findings DESC, ecosystem ASC)
					FROM eco_stats
				), '[]'::jsonb)
			) AS doc
			FROM scoped_mat
		),
		adv_keys AS MATERIALIZED (
			SELECT
				vulnerability_id,
				max(CASE upper(severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_rank,
				bool_or(kev_exploited) AS kev_exploited,
				max(max_epss) AS max_epss,
				COUNT(*)::int AS finding_count,
				COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fixable_count,
				COUNT(*) FILTER (WHERE assessment_state = '')::int AS unassessed_count,
				COUNT(DISTINCT project_id)::int AS project_count,
				COUNT(DISTINCT (ecosystem, package_name))::int AS package_count,
				max(finished_at) AS finished_at,
				bool_or(production) AS production,
				min(CASE WHEN 'production' = ANY(environments) THEN 0 WHEN 'staging' = ANY(environments) THEN 1 WHEN 'development' = ANY(environments) THEN 2 ELSE 3 END) AS env_rank
			FROM scoped_mat
			WHERE (` + ecoCond + `) AND (` + sevCond + `)
			GROUP BY vulnerability_id
		),
		paged_advs AS MATERIALIZED (
			SELECT *, ROW_NUMBER() OVER (ORDER BY ` + orderExpr + `) AS ord
			FROM adv_keys
			ORDER BY ` + orderExpr + `
			LIMIT $` + fmt.Sprint(limitPos) + ` OFFSET $` + fmt.Sprint(offsetPos) + `
		),
		adv_details AS (
			SELECT pa.ord,
				COALESCE(max(sf.summary) FILTER (WHERE sf.summary <> ''), '') AS summary,
				jsonb_agg(DISTINCT jsonb_build_object('id', f.project_id, 'name', f.repo_full_name)) AS projects_json,
				array_agg(DISTINCT f.package_name ORDER BY f.package_name) AS package_names,
				array_agg(DISTINCT f.ecosystem ORDER BY f.ecosystem) AS ecosystems,
				jsonb_agg(to_jsonb(sf.aliases)) AS aliases_raw,
				jsonb_agg(to_jsonb(f.source_keys)) AS sources_raw,
				` + advOpenPRCount + `,
				` + advOpenIssueCount + `
			FROM scoped_mat f
			JOIN paged_advs pa ON f.vulnerability_id = pa.vulnerability_id
			JOIN scan_findings sf ON sf.id = f.id
			WHERE (` + ecoCondF + `) AND (` + sevCondF + `)
			GROUP BY pa.ord
		),
		paged AS (
			SELECT pa.ord, pa.vulnerability_id, d.summary, pa.max_rank, pa.kev_exploited, pa.max_epss,
				pa.finding_count, pa.fixable_count, pa.unassessed_count, pa.project_count, pa.package_count,
				d.projects_json, d.package_names, d.ecosystems, d.aliases_raw, d.sources_raw,
				d.open_pr_count, d.open_issue_count, pa.finished_at
			FROM paged_advs pa
			JOIN adv_details d ON d.ord = pa.ord
		)
		SELECT 0 AS ord, 'summary' AS kind,
			jsonb_build_object(
				'summary', (SELECT doc FROM summary_doc),
				'total', (SELECT COUNT(*)::int FROM adv_keys)
			) AS payload
		UNION ALL
		SELECT p.ord, 'group' AS kind, to_jsonb(p) AS payload FROM paged p
		ORDER BY ord`

	type rawAdvGroup struct {
		VulnerabilityID string          `json:"vulnerability_id"`
		Summary         string          `json:"summary"`
		MaxRank         int             `json:"max_rank"`
		KEVExploited    bool            `json:"kev_exploited"`
		MaxEPSS         *float64        `json:"max_epss"`
		FindingCount    int             `json:"finding_count"`
		FixableCount    int             `json:"fixable_count"`
		UnassessedCount int             `json:"unassessed_count"`
		ProjectCount    int             `json:"project_count"`
		PackageCount    int             `json:"package_count"`
		ProjectsJSON    json.RawMessage `json:"projects_json"`
		PackageNames    []string        `json:"package_names"`
		Ecosystems      []string        `json:"ecosystems"`
		AliasesRaw      json.RawMessage `json:"aliases_raw"`
		SourcesRaw      json.RawMessage `json:"sources_raw"`
		OpenPRCount     int             `json:"open_pr_count"`
		OpenIssueCount  int             `json:"open_issue_count"`
		FinishedAt      time.Time       `json:"finished_at"`
	}

	summary := PortfolioPackagesSummary{Ecosystems: []PortfolioEcosystemStat{}}
	out := []PortfolioAdvisoryGroup{}
	totalGroups := 0
	err := s.withReadWorkMem(ctx, func(tx pgx.Tx) error {
		rows, qerr := tx.Query(ctx, groupedQuery, queryArgs...)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var (
				ord  int
				kind string
				raw  []byte
			)
			if err := rows.Scan(&ord, &kind, &raw); err != nil {
				return err
			}
			switch kind {
			case "summary":
				var doc struct {
					Summary PortfolioPackagesSummary `json:"summary"`
					Total   int                      `json:"total"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					return fmt.Errorf("decode portfolio advisory summary: %w", err)
				}
				summary = doc.Summary
				if summary.Ecosystems == nil {
					summary.Ecosystems = []PortfolioEcosystemStat{}
				}
				totalGroups = doc.Total
			case "group":
				var rv rawAdvGroup
				if err := json.Unmarshal(raw, &rv); err != nil {
					return fmt.Errorf("decode portfolio advisory group: %w", err)
				}
				row := PortfolioAdvisoryGroup{
					VulnerabilityID: rv.VulnerabilityID,
					Summary:         rv.Summary,
					Severity:        severityFromRank(rv.MaxRank),
					KEVExploited:    rv.KEVExploited,
					MaxEPSS:         rv.MaxEPSS,
					FindingCount:    rv.FindingCount,
					FixableCount:    rv.FixableCount,
					UnassessedCount: rv.UnassessedCount,
					ProjectCount:    rv.ProjectCount,
					PackageCount:    rv.PackageCount,
					PackageNames:    nonNil(rv.PackageNames),
					Ecosystems:      nonNil(rv.Ecosystems),
					Aliases:         flattenUniqueStrings(rv.AliasesRaw),
					SourceKeys:      flattenUniqueStrings(rv.SourcesRaw),
					OpenPRCount:     rv.OpenPRCount,
					OpenIssueCount:  rv.OpenIssueCount,
					FinishedAt:      rv.FinishedAt,
				}
				row.ProjectIDs, row.ProjectNames = decodeProjectRefs(rv.ProjectsJSON)
				out = append(out, row)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, PortfolioPackagesSummary{}, 0, err
	}
	return out, summary, totalGroups, nil
}

func normalizePortfolioEcosystemFilter(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "go":
		return "golang"
	case "rubygems":
		return "gem"
	case "crates.io":
		return "cargo"
	case "packagist":
		return "composer"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}
