package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/ingest"
	"github.com/dvorinka/parcelot/internal/scancontract"
)

// IngestedFinding is one row from an imported SARIF/generic/CSAF document.
type IngestedFinding struct {
	ID                 uuid.UUID      `json:"id"`
	OrgID              uuid.UUID      `json:"org_id"`
	ProjectID          uuid.UUID      `json:"project_id"`
	ScanRequestID      uuid.UUID      `json:"scan_request_id"`
	ScanRunID          uuid.UUID      `json:"scan_run_id"`
	SourceFormat       string         `json:"source_format"`
	EngineName         string         `json:"engine_name"`
	EngineVersion      string         `json:"engine_version"`
	EngineConfigSHA256 string         `json:"engine_config_sha256"`
	DedupeKey          string         `json:"dedupe_key"`
	RuleID             string         `json:"rule_id"`
	Title              string         `json:"title"`
	Severity           string         `json:"severity"`
	Message            string         `json:"message"`
	SourcePath         string         `json:"source_path"`
	StartLine          int            `json:"start_line"`
	EndLine            int            `json:"end_line"`
	StartColumn        int            `json:"start_column"`
	EndColumn          int            `json:"end_column"`
	Evidence           map[string]any `json:"evidence"`
	Properties         map[string]any `json:"properties"`
	CreatedAt          time.Time      `json:"created_at"`
}

// PersistImportedFindings stores one imported generic document as a succeeded
// workerless scan request/run with immutable raw and normalized artifacts and
// normalized ingested findings.
func (s *Store) PersistImportedFindings(ctx context.Context, p struct {
	OrgID              uuid.UUID
	ProjectID          uuid.UUID
	RequestedBy        uuid.UUID
	ScanRequestID      uuid.UUID
	ScanRunID          uuid.UUID
	ScanType           scancontract.ScanType
	SourceFormat       string
	Target             scancontract.ScanTarget
	Engine             scancontract.EngineSpec
	EngineDisplayName  string
	InputDigest        string
	IdempotencyKey     string
	RawArtifact        scancontract.ArtifactRef
	NormalizedArtifact scancontract.ArtifactRef
	Document           ingest.Document
	Warnings           []string
	FinishedAt         time.Time
}) (ScanRequest, ScanEvidence, []IngestedFinding, error) {
	finishedAt := p.FinishedAt.UTC()
	if finishedAt.IsZero() {
		finishedAt = time.Now().UTC()
	}
	targetJSON, err := json.Marshal(p.Target)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, fmt.Errorf("encode target: %w", err)
	}
	engineJSON, err := json.Marshal(p.Engine)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, fmt.Errorf("encode engine: %w", err)
	}
	isolation := scancontract.IsolationPolicy{
		DisposableWorkspace: true, NetworkPolicy: "artifact-only", CredentialMode: "none",
		ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
		MaxOutputBytes: ingest.MaxBytes, MaxArtifactBytes: ingest.MaxBytes,
		MaxMemoryMiB: 128, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 64,
	}
	isolationJSON, err := json.Marshal(isolation)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	rawCopy, normCopy := p.RawArtifact, p.NormalizedArtifact
	resultEnvelope := scancontract.ResultEnvelope{
		Contract: scancontract.Version, ScanRequestID: p.ScanRequestID, ScanRunID: p.ScanRunID, OrgID: p.OrgID,
		InputDigest: p.InputDigest, Status: scancontract.ResultSucceeded,
		Engine:    scancontract.EngineEvidence{Name: p.Engine.Name, Version: p.Engine.Version, ConfigSHA256: p.Engine.ConfigSHA256},
		StartedAt: finishedAt, FinishedAt: finishedAt, RawOutput: &rawCopy, NormalizedOutput: &normCopy,
		Summary: scancontract.ScanSummary{
			FindingCount: len(p.Document.Findings), WarningCount: len(p.Warnings), Warnings: p.Warnings,
		},
	}
	if err := resultEnvelope.Validate(); err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, fmt.Errorf("validate imported findings result: %w", err)
	}
	resultJSON, err := json.Marshal(resultEnvelope)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var requestedBy *uuid.UUID
	if p.RequestedBy != uuid.Nil {
		id := p.RequestedBy
		requestedBy = &id
	}
	req, err := scanRequest(tx.QueryRow(ctx, `
		INSERT INTO scan_requests (id, org_id, project_id, scan_type, status, target, engine, isolation,
			input_digest, idempotency_key, priority, timeout_seconds, max_attempts, requested_by)
		VALUES ($1,$2,$3,$4,'succeeded',$5,$6,$7,$8,$9,100,300,1,$10)
		RETURNING `+scanRequestCols,
		p.ScanRequestID, p.OrgID, p.ProjectID, string(p.ScanType), string(targetJSON), string(engineJSON), string(isolationJSON),
		p.InputDigest, p.IdempotencyKey, requestedBy))
	if err != nil {
		if isUniqueViolation(err) {
			return ScanRequest{}, ScanEvidence{}, nil, ErrExists
		}
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	run, err := scanRun(tx.QueryRow(ctx, `
		INSERT INTO scan_runs (id, org_id, scan_request_id, project_id, worker_id, attempt, status,
			input_digest, lease_id, lease_expires_at, work_envelope, result_envelope, started_at, finished_at)
		VALUES ($1,$2,$3,$4,NULL,1,'succeeded',$5,$6,$7,'{}'::jsonb,$8,$9,$9)
		RETURNING `+scanRunCols,
		p.ScanRunID, p.OrgID, req.ID, p.ProjectID, p.InputDigest, uuid.New(), finishedAt, string(resultJSON), finishedAt))
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	for _, ref := range []scancontract.ArtifactRef{p.RawArtifact, p.NormalizedArtifact} {
		runID := run.ID
		if err := insertScanArtifact(ctx, tx, ScanArtifact{
			OrgID: p.OrgID, ScanRequestID: req.ID, ScanRunID: &runID,
			Kind: string(ref.Kind), Storage: ref.Storage, Key: ref.Key, SHA256: ref.SHA256,
			SizeBytes: ref.SizeBytes, MediaType: ref.MediaType, Schema: ref.Schema,
		}); err != nil {
			return ScanRequest{}, ScanEvidence{}, nil, err
		}
	}
	warningsRaw, _ := json.Marshal(nonNil(p.Warnings))
	coverage := normalizeScanCoverage(ScanCoverage{})
	coverageRaw, _ := json.Marshal(coverage)
	if _, err := tx.Exec(ctx, `
		INSERT INTO scan_evidence (scan_run_id, org_id, project_id, scan_request_id, scan_type, schema, input_scope, normalized_sha256,
			package_count, finding_count, truncated, warnings, coverage, incomplete_file_count, finished_at, commit_sha, branch, on_default_branch)
		VALUES ($1,$2,$3,$4,$5,$6,'',$7,0,$8,false,$9,$10,0,$11,'','',true)`,
		run.ID, run.OrgID, req.ProjectID, req.ID, string(p.ScanType), p.NormalizedArtifact.Schema, p.NormalizedArtifact.SHA256,
		len(p.Document.Findings), string(warningsRaw), string(coverageRaw), finishedAt); err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	engineDisplayName := strings.TrimSpace(p.EngineDisplayName)
	if engineDisplayName == "" {
		engineDisplayName = p.Engine.Name
	}
	rows := make([][]any, 0, len(p.Document.Findings))
	for _, f := range p.Document.Findings {
		evidenceRaw, err := json.Marshal(ifNil(f.Evidence))
		if err != nil {
			return ScanRequest{}, ScanEvidence{}, nil, err
		}
		propertiesRaw, err := json.Marshal(ifNil(f.Properties))
		if err != nil {
			return ScanRequest{}, ScanEvidence{}, nil, err
		}
		name, version := engineDisplayName, p.Engine.Version
		if f.EngineName != "" {
			name, version = f.EngineName, f.EngineVersion
		}
		rows = append(rows, []any{
			run.OrgID, req.ProjectID, req.ID, run.ID, p.Document.SourceFormat,
			name, version, p.Engine.ConfigSHA256, f.DedupeKey,
			f.RuleID, f.Title, f.Severity, f.Message, f.SourcePath,
			f.StartLine, f.EndLine, f.StartColumn, f.EndColumn, string(evidenceRaw), string(propertiesRaw),
		})
	}
	if len(rows) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"ingested_findings"},
			[]string{"org_id", "project_id", "scan_request_id", "scan_run_id", "source_format",
				"engine_name", "engine_version", "engine_config_sha256", "dedupe_key",
				"rule_id", "title", "severity", "message", "source_path",
				"start_line", "end_line", "start_column", "end_column", "evidence", "properties"},
			pgx.CopyFromRows(rows)); err != nil {
			return ScanRequest{}, ScanEvidence{}, nil, err
		}
	}
	ev, err := scanEvidence(tx.QueryRow(ctx, `SELECT `+scanEvidenceCols+` FROM scan_evidence WHERE scan_run_id=$1`, run.ID))
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	stored, _, err := s.ListIngestedFindings(ctx, p.OrgID, p.ProjectID, IngestedFindingFilter{ScanRequestID: &req.ID, Limit: 5000})
	if err != nil {
		return ScanRequest{}, ScanEvidence{}, nil, err
	}
	return req, ev, stored, nil
}

func ifNil(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

// IngestedFindingFilter bounds an ingested-findings list.
type IngestedFindingFilter struct {
	ScanRequestID *uuid.UUID
	SourceFormat  string
	Limit         int
	Offset        int
}

// ListIngestedFindings returns newest-first ingested findings for one project.
func (s *Store) ListIngestedFindings(ctx context.Context, orgID, projectID uuid.UUID, filter IngestedFindingFilter) ([]IngestedFinding, int, error) {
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
	conds := []string{"org_id=$1", "project_id=$2"}
	args := []any{orgID, projectID}
	if filter.ScanRequestID != nil {
		args = append(args, *filter.ScanRequestID)
		conds = append(conds, fmt.Sprintf("scan_request_id=$%d", len(args)))
	}
	if format := strings.ToLower(strings.TrimSpace(filter.SourceFormat)); format != "" {
		switch format {
		case "sarif", "generic", "csaf":
		default:
			return nil, 0, fmt.Errorf("%w: unsupported source_format %q", ErrInvalid, format)
		}
		args = append(args, format)
		conds = append(conds, fmt.Sprintf("source_format=$%d", len(args)))
	}
	where := strings.Join(conds, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM ingested_findings WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT id, org_id, project_id, scan_request_id, scan_run_id, source_format,
			engine_name, engine_version, engine_config_sha256, dedupe_key, rule_id, title, severity, message,
			source_path, start_line, end_line, start_column, end_column, evidence, properties, created_at
		FROM ingested_findings WHERE %s
		ORDER BY created_at DESC, rule_id, source_path, start_line, id
		LIMIT $%d OFFSET $%d`, where, len(pageArgs)-1, len(pageArgs)), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []IngestedFinding{}
	for rows.Next() {
		var f IngestedFinding
		var evidenceRaw, propertiesRaw []byte
		if err := rows.Scan(&f.ID, &f.OrgID, &f.ProjectID, &f.ScanRequestID, &f.ScanRunID, &f.SourceFormat,
			&f.EngineName, &f.EngineVersion, &f.EngineConfigSHA256, &f.DedupeKey, &f.RuleID, &f.Title, &f.Severity, &f.Message,
			&f.SourcePath, &f.StartLine, &f.EndLine, &f.StartColumn, &f.EndColumn, &evidenceRaw, &propertiesRaw, &f.CreatedAt); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal(evidenceRaw, &f.Evidence); err != nil {
			return nil, 0, fmt.Errorf("decode ingested finding evidence: %w", err)
		}
		if err := json.Unmarshal(propertiesRaw, &f.Properties); err != nil {
			return nil, 0, fmt.Errorf("decode ingested finding properties: %w", err)
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// FindingSourcePaths returns distinct source_path values recorded for one
// package PURL and vulnerability id in the project's persisted scan evidence.
func (s *Store) FindingSourcePaths(ctx context.Context, orgID, projectID uuid.UUID, purl, vulnerabilityID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT f.source_path
		FROM scan_findings f
		JOIN scan_evidence e ON e.scan_run_id = f.scan_run_id
		WHERE f.org_id=$1 AND e.project_id=$2 AND f.package_purl=$3 AND f.vulnerability_id=$4
		ORDER BY f.source_path`, orgID, projectID, purl, vulnerabilityID)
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
