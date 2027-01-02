package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AllowedCustomRolePermissions bounds custom role capabilities to explicit verbs.
var AllowedCustomRolePermissions = map[string]bool{
	"projects:read":     true,
	"projects:write":    true,
	"scans:run":         true,
	"findings:triage":   true,
	"policies:manage":   true,
	"compliance:export": true,
	"audit:read":        true,
	"cases:manage":      true,
}

// CustomRole defines an org-scoped RBAC permission bundle.
type CustomRole struct {
	ID          uuid.UUID  `json:"id"`
	OrgID       uuid.UUID  `json:"org_id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Permissions []string   `json:"permissions"`
	CreatedBy   *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// OrgAccessPolicy governs CIDR allowlists, max session TTL, API RPM quota, and break-glass audit.
type OrgAccessPolicy struct {
	OrgID           uuid.UUID  `json:"org_id"`
	AllowedCIDRs    []string   `json:"allowed_cidrs"`
	MaxSessionHours int        `json:"max_session_hours"`
	APIRateLimitRPM int        `json:"api_rate_limit_rpm"`
	BreakGlassAudit bool       `json:"break_glass_audit"`
	UpdatedBy       *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

func (s *Store) ListCustomRoles(ctx context.Context, orgID uuid.UUID) ([]CustomRole, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, name, description, permissions, created_by, created_at, updated_at
		FROM custom_roles WHERE org_id = $1 ORDER BY name ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomRole{}
	for rows.Next() {
		var r CustomRole
		if err := rows.Scan(&r.ID, &r.OrgID, &r.Name, &r.Description, &r.Permissions, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Permissions = nonNil(r.Permissions)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertCustomRole(ctx context.Context, orgID uuid.UUID, actorID *uuid.UUID, name, description string, perms []string) (CustomRole, error) {
	var r CustomRole
	err := s.pool.QueryRow(ctx, `
		INSERT INTO custom_roles (org_id, name, description, permissions, created_by)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (org_id, name) DO UPDATE SET
			description = EXCLUDED.description,
			permissions = EXCLUDED.permissions,
			updated_at = now()
		RETURNING id, org_id, name, description, permissions, created_by, created_at, updated_at`,
		orgID, name, description, nonNil(perms), actorID).Scan(
		&r.ID, &r.OrgID, &r.Name, &r.Description, &r.Permissions, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	r.Permissions = nonNil(r.Permissions)
	return r, err
}

func (s *Store) DeleteCustomRole(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM custom_roles WHERE org_id = $1 AND id = $2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetOrgAccessPolicy(ctx context.Context, orgID uuid.UUID) (OrgAccessPolicy, error) {
	var p OrgAccessPolicy
	err := s.pool.QueryRow(ctx, `
		SELECT org_id, allowed_cidrs, max_session_hours, api_rate_limit_rpm, break_glass_audit, updated_by, updated_at
		FROM org_access_policies WHERE org_id = $1`, orgID).Scan(
		&p.OrgID, &p.AllowedCIDRs, &p.MaxSessionHours, &p.APIRateLimitRPM, &p.BreakGlassAudit, &p.UpdatedBy, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrgAccessPolicy{OrgID: orgID, AllowedCIDRs: []string{}, MaxSessionHours: 168, BreakGlassAudit: true}, nil
	}
	if err != nil {
		return OrgAccessPolicy{}, err
	}
	p.AllowedCIDRs = nonNil(p.AllowedCIDRs)
	return p, nil
}

func (s *Store) UpsertOrgAccessPolicy(ctx context.Context, orgID uuid.UUID, actorID *uuid.UUID, p OrgAccessPolicy) (OrgAccessPolicy, error) {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO org_access_policies (org_id, allowed_cidrs, max_session_hours, api_rate_limit_rpm, break_glass_audit, updated_by, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (org_id) DO UPDATE SET
			allowed_cidrs = EXCLUDED.allowed_cidrs,
			max_session_hours = EXCLUDED.max_session_hours,
			api_rate_limit_rpm = EXCLUDED.api_rate_limit_rpm,
			break_glass_audit = EXCLUDED.break_glass_audit,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()`,
		orgID, nonNil(p.AllowedCIDRs), p.MaxSessionHours, p.APIRateLimitRPM, p.BreakGlassAudit, actorID)
	if err != nil {
		return OrgAccessPolicy{}, err
	}
	return s.GetOrgAccessPolicy(ctx, orgID)
}
