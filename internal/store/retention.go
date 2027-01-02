package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LegalHold prevents retention pruning for the covered scope while Active is true.
type LegalHold struct {
	ID         uuid.UUID  `json:"id"`
	OrgID      uuid.UUID  `json:"org_id"`
	Name       string     `json:"name"`
	Reason     string     `json:"reason"`
	Scope      string     `json:"scope"`
	Active     bool       `json:"active"`
	CreatedBy  *uuid.UUID `json:"created_by,omitempty"`
	ReleasedBy *uuid.UUID `json:"released_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ReleasedAt *time.Time `json:"released_at,omitempty"`
}

// RetentionRun records one dry-run or executed history pruning sweep.
type RetentionRun struct {
	ID                    uuid.UUID      `json:"id"`
	OrgID                 uuid.UUID      `json:"org_id"`
	DryRun                bool           `json:"dry_run"`
	RetentionDays         int            `json:"retention_days"`
	DeletedCounts         map[string]int `json:"deleted_counts"`
	SkippedDueToLegalHold bool           `json:"skipped_due_to_legal_hold"`
	ActorID               *uuid.UUID     `json:"actor_id,omitempty"`
	CreatedAt             time.Time      `json:"created_at"`
}

func (s *Store) CreateLegalHold(ctx context.Context, orgID uuid.UUID, actorID *uuid.UUID, name, reason, scope string) (LegalHold, error) {
	var h LegalHold
	err := s.pool.QueryRow(ctx, `
		INSERT INTO org_legal_holds (org_id, name, reason, scope, active, created_by)
		VALUES ($1,$2,$3,$4,true,$5)
		RETURNING id, org_id, name, reason, scope, active, created_by, released_by, created_at, released_at`,
		orgID, name, reason, scope, actorID).Scan(
		&h.ID, &h.OrgID, &h.Name, &h.Reason, &h.Scope, &h.Active,
		&h.CreatedBy, &h.ReleasedBy, &h.CreatedAt, &h.ReleasedAt)
	return h, err
}

func (s *Store) ReleaseLegalHold(ctx context.Context, orgID, id uuid.UUID, actorID *uuid.UUID) (LegalHold, error) {
	var h LegalHold
	err := s.pool.QueryRow(ctx, `
		UPDATE org_legal_holds SET active = false, released_by = $3, released_at = now()
		WHERE org_id = $1 AND id = $2 AND active = true
		RETURNING id, org_id, name, reason, scope, active, created_by, released_by, created_at, released_at`,
		orgID, id, actorID).Scan(
		&h.ID, &h.OrgID, &h.Name, &h.Reason, &h.Scope, &h.Active,
		&h.CreatedBy, &h.ReleasedBy, &h.CreatedAt, &h.ReleasedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return LegalHold{}, ErrNotFound
	}
	return h, err
}

func (s *Store) ListLegalHolds(ctx context.Context, orgID uuid.UUID) ([]LegalHold, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, name, reason, scope, active, created_by, released_by, created_at, released_at
		FROM org_legal_holds WHERE org_id = $1 ORDER BY active DESC, created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LegalHold{}
	for rows.Next() {
		var h LegalHold
		if err := rows.Scan(&h.ID, &h.OrgID, &h.Name, &h.Reason, &h.Scope, &h.Active,
			&h.CreatedBy, &h.ReleasedBy, &h.CreatedAt, &h.ReleasedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// PruneExpiredHistory counts or deletes expired telemetry/verdict/campaign-event
// records older than retentionDays. Any active legal hold covering 'all' or the
// target scope prevents deletion and marks SkippedDueToLegalHold=true.
func (s *Store) PruneExpiredHistory(ctx context.Context, orgID uuid.UUID, actorID *uuid.UUID, retentionDays int, dryRun bool) (RetentionRun, error) {
	if retentionDays <= 0 {
		return RetentionRun{OrgID: orgID, DryRun: dryRun, RetentionDays: retentionDays, DeletedCounts: map[string]int{}}, nil
	}
	var holdActive bool
	if err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM org_legal_holds WHERE org_id = $1 AND active = true AND scope IN ('all','audit','evidence','scans'))`,
		orgID).Scan(&holdActive); err != nil {
		return RetentionRun{}, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays)
	counts := map[string]int{}
	if !holdActive {
		tables := []struct {
			name string
			col  string
		}{
			{"aarts_verdicts", "created_at"},
			{"agent_pr_guard_evaluations", "created_at"},
			{"remediation_campaign_events", "created_at"},
		}
		for _, tbl := range tables {
			var n int
			if dryRun {
				if err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT COUNT(*)::int FROM %s WHERE org_id = $1 AND %s < $2`, tbl.name, tbl.col), orgID, cutoff).Scan(&n); err != nil {
					return RetentionRun{}, err
				}
			} else {
				tag, err := s.pool.Exec(ctx, fmt.Sprintf(`DELETE FROM %s WHERE org_id = $1 AND %s < $2`, tbl.name, tbl.col), orgID, cutoff)
				if err != nil {
					return RetentionRun{}, err
				}
				n = int(tag.RowsAffected())
			}
			counts[tbl.name] = n
		}
	}
	countsJSON, _ := json.Marshal(counts)
	var run RetentionRun
	var rawCounts []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO retention_runs (org_id, dry_run, retention_days, deleted_counts, skipped_due_to_legal_hold, actor_id)
		VALUES ($1,$2,$3,$4::jsonb,$5,$6)
		RETURNING id, org_id, dry_run, retention_days, deleted_counts, skipped_due_to_legal_hold, actor_id, created_at`,
		orgID, dryRun, retentionDays, string(countsJSON), holdActive, actorID).Scan(
		&run.ID, &run.OrgID, &run.DryRun, &run.RetentionDays, &rawCounts,
		&run.SkippedDueToLegalHold, &run.ActorID, &run.CreatedAt)
	if err != nil {
		return RetentionRun{}, err
	}
	_ = json.Unmarshal(rawCounts, &run.DeletedCounts)
	if run.DeletedCounts == nil {
		run.DeletedCounts = map[string]int{}
	}
	return run, nil
}
