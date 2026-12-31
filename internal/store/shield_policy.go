package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/shieldpolicy"
)

// ShieldPolicyRecord is one org's stored install-gate policy with revision.
type ShieldPolicyRecord struct {
	OrgID     uuid.UUID           `json:"org_id"`
	Revision  int                 `json:"revision"`
	Policy    shieldpolicy.Policy `json:"policy"`
	UpdatedBy *uuid.UUID          `json:"updated_by,omitempty"`
	CreatedAt time.Time           `json:"created_at"`
	UpdatedAt time.Time           `json:"updated_at"`
}

// ShieldPolicy returns the stored policy or defaults when none is configured.
func (s *Store) ShieldPolicy(ctx context.Context, orgID uuid.UUID) (ShieldPolicyRecord, error) {
	var rec ShieldPolicyRecord
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT org_id, revision, policy, updated_by, created_at, updated_at
		FROM shield_policies WHERE org_id=$1`, orgID).Scan(&rec.OrgID, &rec.Revision, &raw, &rec.UpdatedBy, &rec.CreatedAt, &rec.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		now := time.Now().UTC()
		return ShieldPolicyRecord{OrgID: orgID, Revision: 0, Policy: shieldpolicy.DefaultPolicy(), CreatedAt: now, UpdatedAt: now}, nil
	}
	if err != nil {
		return ShieldPolicyRecord{}, err
	}
	if err := json.Unmarshal(raw, &rec.Policy); err != nil {
		return ShieldPolicyRecord{}, fmt.Errorf("decode shield policy: %w", err)
	}
	if err := rec.Policy.Normalize(); err != nil {
		return ShieldPolicyRecord{}, err
	}
	return rec, nil
}

// UpsertShieldPolicy validates and replaces an organization's shield policy.
func (s *Store) UpsertShieldPolicy(ctx context.Context, orgID uuid.UUID, policy shieldpolicy.Policy, updatedBy *uuid.UUID) (ShieldPolicyRecord, error) {
	if err := policy.Normalize(); err != nil {
		return ShieldPolicyRecord{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return ShieldPolicyRecord{}, err
	}
	var rec ShieldPolicyRecord
	var stored []byte
	err = s.pool.QueryRow(ctx, `
		INSERT INTO shield_policies (org_id, revision, policy, updated_by)
		VALUES ($1, 1, $2::jsonb, $3)
		ON CONFLICT (org_id) DO UPDATE SET revision=shield_policies.revision+1, policy=EXCLUDED.policy,
			updated_by=EXCLUDED.updated_by, updated_at=now()
		RETURNING org_id, revision, policy, updated_by, created_at, updated_at`,
		orgID, string(raw), updatedBy).Scan(&rec.OrgID, &rec.Revision, &stored, &rec.UpdatedBy, &rec.CreatedAt, &rec.UpdatedAt)
	if err != nil {
		return ShieldPolicyRecord{}, err
	}
	rec.Policy = policy
	return rec, nil
}

// ShieldException is one scoped install-gate exception with dual-control
// approval and expiry.
type ShieldException struct {
	ID           uuid.UUID  `json:"id"`
	OrgID        uuid.UUID  `json:"org_id"`
	ProjectID    *uuid.UUID `json:"project_id,omitempty"`
	Ecosystem    string     `json:"ecosystem"`
	PackageName  string     `json:"package_name"`
	Version      string     `json:"version"`
	Environment  string     `json:"environment"`
	SignalID     string     `json:"signal_id"`
	Effect       string     `json:"effect"`
	Reason       string     `json:"reason"`
	Status       string     `json:"status"`
	RequestedBy  uuid.UUID  `json:"requested_by"`
	ApprovedBy   *uuid.UUID `json:"approved_by,omitempty"`
	DecisionNote string     `json:"decision_note"`
	ExpiresAt    time.Time  `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
	ApprovedAt   *time.Time `json:"approved_at,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

const shieldExceptionCols = `id, org_id, project_id, ecosystem, package_name, version, environment,
	signal_id, effect, reason, CASE WHEN status='active' AND expires_at <= now() THEN 'expired' ELSE status END,
	requested_by, approved_by, decision_note, expires_at, created_at, approved_at, updated_at`

func scanShieldException(row interface{ Scan(...any) error }) (ShieldException, error) {
	var e ShieldException
	err := row.Scan(&e.ID, &e.OrgID, &e.ProjectID, &e.Ecosystem, &e.PackageName, &e.Version, &e.Environment,
		&e.SignalID, &e.Effect, &e.Reason, &e.Status, &e.RequestedBy, &e.ApprovedBy, &e.DecisionNote,
		&e.ExpiresAt, &e.CreatedAt, &e.ApprovedAt, &e.UpdatedAt)
	return e, err
}

// CreateShieldException creates a pending exception request. Approval by a
// distinct user is required before it becomes active.
func (s *Store) CreateShieldException(ctx context.Context, in ShieldException) (ShieldException, error) {
	in.PackageName = strings.TrimSpace(in.PackageName)
	in.Ecosystem = strings.ToLower(strings.TrimSpace(in.Ecosystem))
	in.Version = strings.TrimSpace(in.Version)
	in.SignalID = strings.TrimSpace(in.SignalID)
	in.Reason = strings.TrimSpace(in.Reason)
	in.Environment = strings.ToLower(strings.TrimSpace(in.Environment))
	if in.Environment == "" {
		in.Environment = shieldpolicy.EnvAll
	}
	if in.Effect == "" {
		in.Effect = "allow"
	}
	if in.PackageName == "" || len(in.PackageName) > 214 || in.Reason == "" || len(in.Reason) > 1000 {
		return ShieldException{}, fmt.Errorf("%w: package_name and reason are required within bounds", ErrInvalid)
	}
	if in.Environment != shieldpolicy.EnvAll && in.Environment != shieldpolicy.EnvDev && in.Environment != shieldpolicy.EnvCI && in.Environment != shieldpolicy.EnvProd {
		return ShieldException{}, fmt.Errorf("%w: environment must be all, dev, ci or prod", ErrInvalid)
	}
	if in.Effect != "allow" && in.Effect != "warn" {
		return ShieldException{}, fmt.Errorf("%w: effect must be allow or warn", ErrInvalid)
	}
	if !in.ExpiresAt.After(time.Now().UTC()) {
		return ShieldException{}, fmt.Errorf("%w: expires_at must be in the future", ErrInvalid)
	}
	if in.ExpiresAt.After(time.Now().UTC().Add(365 * 24 * time.Hour)) {
		return ShieldException{}, fmt.Errorf("%w: expires_at must be within 365 days", ErrInvalid)
	}
	stored, err := scanShieldException(s.pool.QueryRow(ctx, `
		INSERT INTO shield_exceptions (org_id, project_id, ecosystem, package_name, version, environment,
			signal_id, effect, reason, status, requested_by, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending',$10,$11)
		RETURNING `+shieldExceptionCols,
		in.OrgID, in.ProjectID, in.Ecosystem, in.PackageName, in.Version, in.Environment,
		in.SignalID, in.Effect, in.Reason, in.RequestedBy, in.ExpiresAt.UTC()))
	if err != nil {
		return ShieldException{}, err
	}
	return stored, nil
}

// ShieldExceptions lists org-scoped exceptions with optional status filter.
func (s *Store) ShieldExceptions(ctx context.Context, orgID uuid.UUID, status string, projectID *uuid.UUID, limit int) ([]ShieldException, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	conds := []string{"org_id=$1"}
	args := []any{orgID}
	if status = strings.ToLower(strings.TrimSpace(status)); status != "" {
		switch status {
		case "pending", "active", "rejected", "revoked", "expired":
		default:
			return nil, fmt.Errorf("%w: unsupported status %q", ErrInvalid, status)
		}
		args = append(args, status)
		conds = append(conds, fmt.Sprintf("(CASE WHEN status='active' AND expires_at <= now() THEN 'expired' ELSE status END)=$%d", len(args)))
	}
	if projectID != nil {
		args = append(args, *projectID)
		conds = append(conds, fmt.Sprintf("(project_id IS NULL OR project_id=$%d)", len(args)))
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s FROM shield_exceptions WHERE %s ORDER BY created_at DESC, id DESC LIMIT $%d`, shieldExceptionCols, strings.Join(conds, " AND "), len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ShieldException{}
	for rows.Next() {
		ex, err := scanShieldException(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ex)
	}
	return out, rows.Err()
}

// ShieldExceptionByID loads one exception.
func (s *Store) ShieldExceptionByID(ctx context.Context, orgID, id uuid.UUID) (ShieldException, error) {
	ex, err := scanShieldException(s.pool.QueryRow(ctx, `SELECT `+shieldExceptionCols+` FROM shield_exceptions WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ShieldException{}, ErrNotFound
	}
	return ex, err
}

// ApproveShieldException activates a pending exception only when the approver
// differs from the requester (dual control) and the exception is unexpired.
func (s *Store) ApproveShieldException(ctx context.Context, orgID, id, approverID uuid.UUID, note string) (ShieldException, error) {
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		return ShieldException{}, fmt.Errorf("%w: decision_note exceeds 1000 characters", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ShieldException{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ex, err := scanShieldException(tx.QueryRow(ctx, `SELECT `+shieldExceptionCols+` FROM shield_exceptions WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ShieldException{}, ErrNotFound
	}
	if err != nil {
		return ShieldException{}, err
	}
	if ex.Status != "pending" {
		return ShieldException{}, fmt.Errorf("%w: only pending exceptions can be approved", ErrConflict)
	}
	if ex.RequestedBy == approverID {
		return ShieldException{}, fmt.Errorf("%w: dual control requires a different approver than the requester", ErrConflict)
	}
	if !ex.ExpiresAt.After(time.Now().UTC()) {
		return ShieldException{}, fmt.Errorf("%w: exception has already expired", ErrConflict)
	}
	updated, err := scanShieldException(tx.QueryRow(ctx, `
		UPDATE shield_exceptions SET status='active', approved_by=$3, approved_at=now(), decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING `+shieldExceptionCols, orgID, id, approverID, note))
	if err != nil {
		return ShieldException{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ShieldException{}, err
	}
	return updated, nil
}

// DecideShieldException records a rejection, revocation or expiry transition.
func (s *Store) DecideShieldException(ctx context.Context, orgID, id, actorID uuid.UUID, action, note string) (ShieldException, error) {
	note = strings.TrimSpace(note)
	if len(note) > 1000 {
		return ShieldException{}, fmt.Errorf("%w: decision_note exceeds 1000 characters", ErrInvalid)
	}
	status := ""
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "reject":
		status = "rejected"
	case "revoke":
		status = "revoked"
	default:
		return ShieldException{}, fmt.Errorf("%w: unsupported exception action %q", ErrInvalid, action)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ShieldException{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ex, err := scanShieldException(tx.QueryRow(ctx, `SELECT `+shieldExceptionCols+` FROM shield_exceptions WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ShieldException{}, ErrNotFound
	}
	if err != nil {
		return ShieldException{}, err
	}
	if status == "rejected" && ex.Status != "pending" {
		return ShieldException{}, fmt.Errorf("%w: only pending exceptions can be rejected", ErrConflict)
	}
	if status == "revoked" && ex.Status != "active" && ex.Status != "pending" {
		return ShieldException{}, fmt.Errorf("%w: only pending or active exceptions can be revoked", ErrConflict)
	}
	updated, err := scanShieldException(tx.QueryRow(ctx, `
		UPDATE shield_exceptions SET status=$3, decision_note=$4, updated_at=now()
		WHERE org_id=$1 AND id=$2 RETURNING `+shieldExceptionCols, orgID, id, status, note))
	if err != nil {
		return ShieldException{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ShieldException{}, err
	}
	return updated, nil
}
