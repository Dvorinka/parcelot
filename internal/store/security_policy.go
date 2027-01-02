package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/secfinding"
)

// SecurityPolicyRuleRecord is one persisted category/environment action rule.
type SecurityPolicyRuleRecord struct {
	ID          uuid.UUID  `json:"id"`
	OrgID       uuid.UUID  `json:"org_id"`
	Category    string     `json:"category"`
	Environment string     `json:"environment"`
	MinSeverity string     `json:"min_severity"`
	Action      string     `json:"action"`
	Enabled     bool       `json:"enabled"`
	CreatedBy   *uuid.UUID `json:"created_by,omitempty"`
	UpdatedBy   *uuid.UUID `json:"updated_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// FindingQuarantineRecord is a reversible non-destructive quarantine flag.
type FindingQuarantineRecord struct {
	ID             uuid.UUID  `json:"id"`
	OrgID          uuid.UUID  `json:"org_id"`
	ProjectID      uuid.UUID  `json:"project_id"`
	FindingRefType string     `json:"finding_ref_type"`
	FindingRefID   string     `json:"finding_ref_id"`
	Category       string     `json:"category"`
	Subject        string     `json:"subject"`
	Status         string     `json:"status"`
	Reason         string     `json:"reason"`
	QuarantinedBy  *uuid.UUID `json:"quarantined_by,omitempty"`
	ReleasedBy     *uuid.UUID `json:"released_by,omitempty"`
	ReleaseReason  string     `json:"release_reason"`
	QuarantinedAt  time.Time  `json:"quarantined_at"`
	ReleasedAt     *time.Time `json:"released_at,omitempty"`
}

const secRuleCols = `id, org_id, category, environment, min_severity, action, enabled, created_by, updated_by, created_at, updated_at`
const quarantineCols = `q.id, q.org_id, q.project_id, q.finding_ref_type, q.finding_ref_id, q.category, q.subject, q.status, q.reason, q.quarantined_by, q.released_by, q.release_reason, q.quarantined_at, q.released_at`

func scanSecRule(row interface{ Scan(...any) error }) (SecurityPolicyRuleRecord, error) {
	var r SecurityPolicyRuleRecord
	err := row.Scan(&r.ID, &r.OrgID, &r.Category, &r.Environment, &r.MinSeverity, &r.Action, &r.Enabled, &r.CreatedBy, &r.UpdatedBy, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

func scanQuarantine(row interface{ Scan(...any) error }) (FindingQuarantineRecord, error) {
	var q FindingQuarantineRecord
	err := row.Scan(&q.ID, &q.OrgID, &q.ProjectID, &q.FindingRefType, &q.FindingRefID, &q.Category, &q.Subject, &q.Status, &q.Reason, &q.QuarantinedBy, &q.ReleasedBy, &q.ReleaseReason, &q.QuarantinedAt, &q.ReleasedAt)
	return q, err
}

func (s *Store) ListSecurityPolicyRules(ctx context.Context, orgID uuid.UUID) ([]SecurityPolicyRuleRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+secRuleCols+` FROM security_policy_rules WHERE org_id=$1 ORDER BY category, environment, action`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SecurityPolicyRuleRecord{}
	for rows.Next() {
		r, err := scanSecRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertSecurityPolicyRule(ctx context.Context, orgID uuid.UUID, r secfinding.PolicyRule, userID *uuid.UUID) (SecurityPolicyRuleRecord, error) {
	return scanSecRule(s.pool.QueryRow(ctx, `
		INSERT INTO security_policy_rules (org_id, category, environment, min_severity, action, enabled, created_by, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$7)
		ON CONFLICT (org_id, category, environment, action) DO UPDATE SET
			min_severity=EXCLUDED.min_severity,
			enabled=EXCLUDED.enabled,
			updated_by=EXCLUDED.updated_by,
			updated_at=now()
		RETURNING `+secRuleCols,
		orgID, strings.ToLower(strings.TrimSpace(r.Category)), strings.ToLower(strings.TrimSpace(r.Environment)),
		strings.ToUpper(strings.TrimSpace(r.MinSeverity)), strings.ToLower(strings.TrimSpace(r.Action)), r.Enabled, userID,
	))
}

func (s *Store) DeleteSecurityPolicyRule(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM security_policy_rules WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListFindingQuarantines(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, status string, limit int) ([]FindingQuarantineRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	args := []any{orgID}
	where := "q.org_id = $1"
	if projectID != nil && *projectID != uuid.Nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND q.project_id = $%d", len(args))
	}
	if v := strings.ToLower(strings.TrimSpace(status)); v != "" {
		args = append(args, v)
		where += fmt.Sprintf(" AND q.status = $%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "q.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s FROM finding_quarantines q WHERE %s ORDER BY q.quarantined_at DESC LIMIT $%d`, quarantineCols, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingQuarantineRecord{}
	for rows.Next() {
		q, err := scanQuarantine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (s *Store) CreateFindingQuarantine(ctx context.Context, q FindingQuarantineRecord) (FindingQuarantineRecord, error) {
	return scanQuarantine(s.pool.QueryRow(ctx, `
		INSERT INTO finding_quarantines AS q (org_id, project_id, finding_ref_type, finding_ref_id, category, subject, status, reason, quarantined_by)
		VALUES ($1,$2,$3,$4,$5,$6,'active',$7,$8)
		RETURNING `+quarantineCols,
		q.OrgID, q.ProjectID, q.FindingRefType, q.FindingRefID, q.Category,
		secfinding.RedactSecrets(q.Subject), secfinding.RedactSecrets(q.Reason), q.QuarantinedBy,
	))
}

func (s *Store) ReleaseFindingQuarantine(ctx context.Context, orgID, id uuid.UUID, releasedBy *uuid.UUID, reason string) (FindingQuarantineRecord, error) {
	q, err := scanQuarantine(s.pool.QueryRow(ctx, `
		UPDATE finding_quarantines AS q
		SET status='released', released_by=$3, release_reason=$4, released_at=now()
		WHERE q.org_id=$1 AND q.id=$2 AND q.status='active'
		RETURNING `+quarantineCols,
		orgID, id, releasedBy, secfinding.RedactSecrets(strings.TrimSpace(reason)),
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingQuarantineRecord{}, ErrNotFound
	}
	return q, err
}
