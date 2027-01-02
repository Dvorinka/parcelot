package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/aibom"
)

type AIBOMComponentRecord struct {
	ID            uuid.UUID       `json:"id"`
	OrgID         uuid.UUID       `json:"org_id"`
	ProjectID     *uuid.UUID      `json:"project_id,omitempty"`
	BOMRef        string          `json:"bom_ref"`
	ComponentType string          `json:"component_type"`
	Name          string          `json:"name"`
	FilePath      string          `json:"file_path"`
	Format        string          `json:"format"`
	Evidence      json.RawMessage `json:"evidence"`
	CreatedAt     time.Time       `json:"created_at"`
}

type AIBOMFindingRecord struct {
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

func (s *Store) SaveAIBOMReport(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, report aibom.Report) ([]AIBOMComponentRecord, []AIBOMFindingRecord, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	comps := make([]AIBOMComponentRecord, 0, len(report.Components))
	for _, c := range report.Components {
		ev, _ := json.Marshal(c.Evidence)
		var r AIBOMComponentRecord
		if err := tx.QueryRow(ctx, `
			INSERT INTO aibom_components (org_id, project_id, bom_ref, component_type, name, file_path, format, evidence)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			RETURNING id, org_id, project_id, bom_ref, component_type, name, file_path, format, evidence, created_at`,
			orgID, projectID, c.ID, c.ComponentType, c.Name, c.FilePath, c.Format, ev,
		).Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.BOMRef, &r.ComponentType, &r.Name, &r.FilePath, &r.Format, &r.Evidence, &r.CreatedAt); err != nil {
			return nil, nil, err
		}
		comps = append(comps, r)
	}

	findings := make([]AIBOMFindingRecord, 0, len(report.Findings))
	for _, f := range report.Findings {
		var r AIBOMFindingRecord
		if err := tx.QueryRow(ctx, `
			INSERT INTO aibom_findings (org_id, project_id, rule_id, severity, file_path, line_number, title, detail, remediation)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING id, org_id, project_id, rule_id, severity, file_path, line_number, title, detail, remediation, created_at`,
			orgID, projectID, f.RuleID, f.Severity, f.FilePath, f.LineNumber, f.Title, f.Detail, f.Remediation,
		).Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.RuleID, &r.Severity, &r.FilePath, &r.LineNumber, &r.Title, &r.Detail, &r.Remediation, &r.CreatedAt); err != nil {
			return nil, nil, err
		}
		findings = append(findings, r)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return comps, findings, nil
}

func (s *Store) ListAIBOMComponents(ctx context.Context, orgID uuid.UUID, limit int) ([]AIBOMComponentRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, bom_ref, component_type, name, file_path, format, evidence, created_at
		FROM aibom_components WHERE org_id=$1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIBOMComponentRecord{}
	for rows.Next() {
		var r AIBOMComponentRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.BOMRef, &r.ComponentType, &r.Name, &r.FilePath, &r.Format, &r.Evidence, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListAIBOMFindings(ctx context.Context, orgID uuid.UUID, limit int) ([]AIBOMFindingRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, rule_id, severity, file_path, line_number, title, detail, remediation, created_at
		FROM aibom_findings WHERE org_id=$1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIBOMFindingRecord{}
	for rows.Next() {
		var r AIBOMFindingRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.RuleID, &r.Severity, &r.FilePath, &r.LineNumber, &r.Title, &r.Detail, &r.Remediation, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
