package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/repoposture"
)

type RepoPostureAuditRecord struct {
	ID         uuid.UUID       `json:"id"`
	OrgID      uuid.UUID       `json:"org_id"`
	ProjectID  *uuid.UUID      `json:"project_id,omitempty"`
	Repository string          `json:"repository"`
	Score      int             `json:"score"`
	ReportJSON json.RawMessage `json:"report_json"`
	CreatedBy  *uuid.UUID      `json:"created_by,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

type CICDFindingRecord struct {
	ID          uuid.UUID  `json:"id"`
	OrgID       uuid.UUID  `json:"org_id"`
	ProjectID   *uuid.UUID `json:"project_id,omitempty"`
	RuleID      string     `json:"rule_id"`
	Severity    string     `json:"severity"`
	FilePath    string     `json:"file_path"`
	LineNumber  int        `json:"line_number"`
	Title       string     `json:"title"`
	Detail      string     `json:"detail"`
	Remediation string     `json:"remediation"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *Store) SaveRepoPostureAudit(ctx context.Context, orgID uuid.UUID, projectID, userID *uuid.UUID, report repoposture.RepoPostureReport) (RepoPostureAuditRecord, error) {
	raw, err := json.Marshal(report)
	if err != nil {
		return RepoPostureAuditRecord{}, err
	}
	var out RepoPostureAuditRecord
	err = s.pool.QueryRow(ctx, `
		INSERT INTO repo_posture_audits (org_id, project_id, repository, score, report_json, created_by)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, org_id, project_id, repository, score, report_json, created_by, created_at`,
		orgID, projectID, report.Repository, report.Score, raw, userID,
	).Scan(&out.ID, &out.OrgID, &out.ProjectID, &out.Repository, &out.Score, &out.ReportJSON, &out.CreatedBy, &out.CreatedAt)
	return out, err
}

func (s *Store) ListRepoPostureAudits(ctx context.Context, orgID uuid.UUID, limit int) ([]RepoPostureAuditRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, repository, score, report_json, created_by, created_at
		FROM repo_posture_audits WHERE org_id=$1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RepoPostureAuditRecord{}
	for rows.Next() {
		var r RepoPostureAuditRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.Repository, &r.Score, &r.ReportJSON, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SaveCICDFindings(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, findings []repoposture.CICDFinding) ([]CICDFindingRecord, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	out := make([]CICDFindingRecord, 0, len(findings))
	for _, f := range findings {
		var r CICDFindingRecord
		if err := tx.QueryRow(ctx, `
			INSERT INTO cicd_findings (org_id, project_id, rule_id, severity, file_path, line_number, title, detail, remediation)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING id, org_id, project_id, rule_id, severity, file_path, line_number, title, detail, remediation, created_at`,
			orgID, projectID, f.RuleID, f.Severity, f.FilePath, f.LineNumber, f.Title, f.Detail, f.Remediation,
		).Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.RuleID, &r.Severity, &r.FilePath, &r.LineNumber, &r.Title, &r.Detail, &r.Remediation, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ListCICDFindings(ctx context.Context, orgID uuid.UUID, limit int) ([]CICDFindingRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, rule_id, severity, file_path, line_number, title, detail, remediation, created_at
		FROM cicd_findings WHERE org_id=$1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CICDFindingRecord{}
	for rows.Next() {
		var r CICDFindingRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.RuleID, &r.Severity, &r.FilePath, &r.LineNumber, &r.Title, &r.Detail, &r.Remediation, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
