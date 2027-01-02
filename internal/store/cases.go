package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type SecurityCase struct {
	ID               uuid.UUID       `json:"id"`
	OrgID            uuid.UUID       `json:"org_id"`
	ProjectID        *uuid.UUID      `json:"project_id,omitempty"`
	Title            string          `json:"title"`
	Description      string          `json:"description"`
	Severity         string          `json:"severity"`
	Status           string          `json:"status"`
	AssigneeID       *uuid.UUID      `json:"assignee_id,omitempty"`
	SLADueAt         *time.Time      `json:"sla_due_at,omitempty"`
	FindingRefs      json.RawMessage `json:"finding_refs"`
	EvidenceSnapshot json.RawMessage `json:"evidence_snapshot"`
	ExternalTracker  string          `json:"external_tracker"`
	ExternalRef      string          `json:"external_ref"`
	CreatedBy        *uuid.UUID      `json:"created_by,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
	SLAOverdue       bool            `json:"sla_overdue"`
}

type SecurityCaseComment struct {
	ID        uuid.UUID  `json:"id"`
	CaseID    uuid.UUID  `json:"case_id"`
	AuthorID  *uuid.UUID `json:"author_id,omitempty"`
	Body      string     `json:"body"`
	EventType string     `json:"event_type"`
	CreatedAt time.Time  `json:"created_at"`
}

func (s *Store) CreateSecurityCase(ctx context.Context, c SecurityCase) (SecurityCase, error) {
	refs := c.FindingRefs
	if len(refs) == 0 {
		refs = json.RawMessage(`[]`)
	}
	ev := c.EvidenceSnapshot
	if len(ev) == 0 {
		ev = json.RawMessage(`{}`)
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO security_cases (org_id, project_id, title, description, severity, status, assignee_id, sla_due_at, finding_refs, evidence_snapshot, external_tracker, external_ref, created_by)
		VALUES ($1,$2,$3,$4,$5,'open',$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12)
		RETURNING id, org_id, project_id, title, description, severity, status, assignee_id, sla_due_at, finding_refs, evidence_snapshot, external_tracker, external_ref, created_by, created_at, updated_at`,
		c.OrgID, c.ProjectID, c.Title, c.Description, c.Severity, c.AssigneeID, c.SLADueAt,
		string(refs), string(ev), c.ExternalTracker, c.ExternalRef, c.CreatedBy).Scan(
		&c.ID, &c.OrgID, &c.ProjectID, &c.Title, &c.Description, &c.Severity, &c.Status,
		&c.AssigneeID, &c.SLADueAt, &c.FindingRefs, &c.EvidenceSnapshot, &c.ExternalTracker,
		&c.ExternalRef, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	c.SLAOverdue = c.SLADueAt != nil && c.SLADueAt.Before(time.Now().UTC()) && c.Status != "resolved" && c.Status != "closed"
	return c, err
}

func (s *Store) ListSecurityCases(ctx context.Context, orgID uuid.UUID, limit int) ([]SecurityCase, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, title, description, severity, status, assignee_id, sla_due_at, finding_refs, evidence_snapshot, external_tracker, external_ref, created_by, created_at, updated_at
		FROM security_cases WHERE org_id = $1 ORDER BY updated_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := []SecurityCase{}
	for rows.Next() {
		var c SecurityCase
		if err := rows.Scan(&c.ID, &c.OrgID, &c.ProjectID, &c.Title, &c.Description, &c.Severity, &c.Status,
			&c.AssigneeID, &c.SLADueAt, &c.FindingRefs, &c.EvidenceSnapshot, &c.ExternalTracker,
			&c.ExternalRef, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.SLAOverdue = c.SLADueAt != nil && c.SLADueAt.Before(now) && c.Status != "resolved" && c.Status != "closed"
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetSecurityCase(ctx context.Context, orgID, id uuid.UUID) (SecurityCase, []SecurityCaseComment, error) {
	var c SecurityCase
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, project_id, title, description, severity, status, assignee_id, sla_due_at, finding_refs, evidence_snapshot, external_tracker, external_ref, created_by, created_at, updated_at
		FROM security_cases WHERE org_id = $1 AND id = $2`, orgID, id).Scan(
		&c.ID, &c.OrgID, &c.ProjectID, &c.Title, &c.Description, &c.Severity, &c.Status,
		&c.AssigneeID, &c.SLADueAt, &c.FindingRefs, &c.EvidenceSnapshot, &c.ExternalTracker,
		&c.ExternalRef, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecurityCase{}, nil, ErrNotFound
	}
	if err != nil {
		return SecurityCase{}, nil, err
	}
	c.SLAOverdue = c.SLADueAt != nil && c.SLADueAt.Before(time.Now().UTC()) && c.Status != "resolved" && c.Status != "closed"
	rows, err := s.pool.Query(ctx, `
		SELECT id, case_id, author_id, body, event_type, created_at
		FROM security_case_comments WHERE org_id = $1 AND case_id = $2 ORDER BY created_at ASC`, orgID, id)
	if err != nil {
		return c, nil, err
	}
	defer rows.Close()
	comments := []SecurityCaseComment{}
	for rows.Next() {
		var cm SecurityCaseComment
		if err := rows.Scan(&cm.ID, &cm.CaseID, &cm.AuthorID, &cm.Body, &cm.EventType, &cm.CreatedAt); err != nil {
			return c, nil, err
		}
		comments = append(comments, cm)
	}
	return c, comments, rows.Err()
}

func (s *Store) UpdateSecurityCaseStatus(ctx context.Context, orgID, id uuid.UUID, status, extTracker, extRef string) (SecurityCase, error) {
	var c SecurityCase
	err := s.pool.QueryRow(ctx, `
		UPDATE security_cases
		SET status = COALESCE(NULLIF($3, ''), status),
			external_tracker = COALESCE(NULLIF($4, ''), external_tracker),
			external_ref = COALESCE(NULLIF($5, ''), external_ref),
			updated_at = now()
		WHERE org_id = $1 AND id = $2
		RETURNING id, org_id, project_id, title, description, severity, status, assignee_id, sla_due_at, finding_refs, evidence_snapshot, external_tracker, external_ref, created_by, created_at, updated_at`,
		orgID, id, status, extTracker, extRef).Scan(
		&c.ID, &c.OrgID, &c.ProjectID, &c.Title, &c.Description, &c.Severity, &c.Status,
		&c.AssigneeID, &c.SLADueAt, &c.FindingRefs, &c.EvidenceSnapshot, &c.ExternalTracker,
		&c.ExternalRef, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecurityCase{}, ErrNotFound
	}
	return c, err
}

func (s *Store) AddSecurityCaseComment(ctx context.Context, orgID, caseID uuid.UUID, authorID *uuid.UUID, body, eventType string) (SecurityCaseComment, error) {
	if eventType == "" {
		eventType = "comment"
	}
	var cm SecurityCaseComment
	err := s.pool.QueryRow(ctx, `
		INSERT INTO security_case_comments (org_id, case_id, author_id, body, event_type)
		SELECT $1, $2, $3, $4, $5
		FROM security_cases
		WHERE org_id = $1 AND id = $2
		RETURNING id, case_id, author_id, body, event_type, created_at`,
		orgID, caseID, authorID, body, eventType).Scan(&cm.ID, &cm.CaseID, &cm.AuthorID, &cm.Body, &cm.EventType, &cm.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SecurityCaseComment{}, ErrNotFound
	}
	return cm, err
}
