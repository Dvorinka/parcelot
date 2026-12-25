package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BoardPlanItem is one remediation upgrade saved on a user's Board plan.
type BoardPlanItem struct {
	Key              string    `json:"key"`
	ProjectID        uuid.UUID `json:"project_id"`
	PackageName      string    `json:"package_name"`
	PackageVersion   string    `json:"package_version"`
	Ecosystem        string    `json:"ecosystem"`
	SourcePath       string    `json:"source_path"`
	SuggestedVersion string    `json:"suggested_version"`
	VulnerabilityIDs []string  `json:"vulnerability_ids"`
	TargetRoute      string    `json:"target_route,omitempty"`
}

// BoardPlan is a user's persisted remediation plan scoped to one organization.
type BoardPlan struct {
	OrgID     uuid.UUID       `json:"org_id"`
	UserID    uuid.UUID       `json:"user_id"`
	Items     []BoardPlanItem `json:"items"`
	UpdatedAt *time.Time      `json:"updated_at,omitempty"`
}

// BoardPlan returns the persisted plan for one user, or an empty plan when
// nothing has been saved yet.
func (s *Store) BoardPlan(ctx context.Context, orgID, userID uuid.UUID) (BoardPlan, error) {
	var raw []byte
	var updatedAt time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT items, updated_at FROM board_plans
		WHERE org_id=$1 AND user_id=$2`, orgID, userID).Scan(&raw, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return BoardPlan{OrgID: orgID, UserID: userID, Items: []BoardPlanItem{}}, nil
	}
	if err != nil {
		return BoardPlan{}, err
	}
	items := []BoardPlanItem{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &items); err != nil {
			return BoardPlan{}, err
		}
	}
	if items == nil {
		items = []BoardPlanItem{}
	}
	return BoardPlan{OrgID: orgID, UserID: userID, Items: items, UpdatedAt: &updatedAt}, nil
}

// PutBoardPlan replaces all items of one user's persisted plan and returns the
// stored plan. The primary key keeps organizations and users isolated.
func (s *Store) PutBoardPlan(ctx context.Context, orgID, userID uuid.UUID, items []BoardPlanItem) (BoardPlan, error) {
	if items == nil {
		items = []BoardPlanItem{}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return BoardPlan{}, err
	}
	var updatedAt time.Time
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO board_plans (org_id, user_id, items)
		VALUES ($1,$2,$3)
		ON CONFLICT (org_id, user_id) DO UPDATE SET
			items=EXCLUDED.items, updated_at=now()
		RETURNING updated_at`, orgID, userID, raw).Scan(&updatedAt); err != nil {
		return BoardPlan{}, err
	}
	return BoardPlan{OrgID: orgID, UserID: userID, Items: items, UpdatedAt: &updatedAt}, nil
}

// DeleteBoardPlan clears one user's persisted plan. Clearing a missing plan is
// idempotent.
func (s *Store) DeleteBoardPlan(ctx context.Context, orgID, userID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM board_plans WHERE org_id=$1 AND user_id=$2`, orgID, userID)
	return err
}
