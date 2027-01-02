package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/attacksurface"
)

type AttackSurfaceSettingsRecord struct {
	OrgID      uuid.UUID `json:"org_id"`
	Enabled    bool      `json:"enabled"`
	KillSwitch bool      `json:"kill_switch"`
	UserAgent  string    `json:"user_agent"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type AttackSurfaceScopeRecord struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	Target            string     `json:"target"`
	TargetType        string     `json:"target_type"`
	Verified          bool       `json:"verified"`
	VerificationToken string     `json:"verification_token"`
	VerifiedAt        *time.Time `json:"verified_at,omitempty"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RateLimitRPM      int        `json:"rate_limit_rpm"`
	CreatedBy         *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

type AttackSurfaceScanRecord struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	ScopeID        uuid.UUID       `json:"scope_id"`
	Target         string          `json:"target"`
	Modules        []string        `json:"modules"`
	Status         string          `json:"status"`
	Findings       json.RawMessage `json:"findings"`
	ReportMarkdown string          `json:"report_markdown"`
	FindingCount   int             `json:"finding_count"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     time.Time       `json:"finished_at"`
	CreatedBy      *uuid.UUID      `json:"created_by,omitempty"`
}

func (s *Store) GetAttackSurfaceSettings(ctx context.Context, orgID uuid.UUID) (AttackSurfaceSettingsRecord, error) {
	out := AttackSurfaceSettingsRecord{
		OrgID:     orgID,
		Enabled:   false,
		UserAgent: attacksurface.DefaultUserAgent,
	}
	err := s.pool.QueryRow(ctx, `
		SELECT org_id, enabled, kill_switch, user_agent, updated_at
		FROM attack_surface_settings WHERE org_id=$1`, orgID,
	).Scan(&out.OrgID, &out.Enabled, &out.KillSwitch, &out.UserAgent, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	return out, err
}

func (s *Store) UpsertAttackSurfaceSettings(ctx context.Context, rec AttackSurfaceSettingsRecord) (AttackSurfaceSettingsRecord, error) {
	ua := strings.TrimSpace(rec.UserAgent)
	if ua == "" {
		ua = attacksurface.DefaultUserAgent
	}
	var out AttackSurfaceSettingsRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO attack_surface_settings (org_id, enabled, kill_switch, user_agent, updated_at)
		VALUES ($1,$2,$3,$4,now())
		ON CONFLICT (org_id) DO UPDATE SET
			enabled=EXCLUDED.enabled,
			kill_switch=EXCLUDED.kill_switch,
			user_agent=EXCLUDED.user_agent,
			updated_at=now()
		RETURNING org_id, enabled, kill_switch, user_agent, updated_at`,
		rec.OrgID, rec.Enabled, rec.KillSwitch, ua,
	).Scan(&out.OrgID, &out.Enabled, &out.KillSwitch, &out.UserAgent, &out.UpdatedAt)
	return out, err
}

func (s *Store) CreateAttackSurfaceScope(ctx context.Context, rec AttackSurfaceScopeRecord) (AttackSurfaceScopeRecord, error) {
	if rec.RateLimitRPM <= 0 {
		rec.RateLimitRPM = 30
	}
	var out AttackSurfaceScopeRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO attack_surface_scopes (org_id, target, target_type, verified, verification_token, verified_at, expires_at, rate_limit_rpm, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (org_id, target) DO UPDATE SET
			target_type=EXCLUDED.target_type,
			verified=false,
			verified_at=NULL,
			verification_token=EXCLUDED.verification_token,
			expires_at=EXCLUDED.expires_at,
			rate_limit_rpm=EXCLUDED.rate_limit_rpm
		RETURNING id, org_id, target, target_type, verified, verification_token, verified_at, expires_at, rate_limit_rpm, created_by, created_at`,
		rec.OrgID, strings.TrimSpace(rec.Target), rec.TargetType, rec.Verified, rec.VerificationToken, rec.VerifiedAt, rec.ExpiresAt, rec.RateLimitRPM, rec.CreatedBy,
	).Scan(&out.ID, &out.OrgID, &out.Target, &out.TargetType, &out.Verified, &out.VerificationToken, &out.VerifiedAt, &out.ExpiresAt, &out.RateLimitRPM, &out.CreatedBy, &out.CreatedAt)
	return out, err
}

func (s *Store) ListAttackSurfaceScopes(ctx context.Context, orgID uuid.UUID) ([]AttackSurfaceScopeRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, target, target_type, verified, verification_token, verified_at, expires_at, rate_limit_rpm, created_by, created_at
		FROM attack_surface_scopes WHERE org_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackSurfaceScopeRecord{}
	for rows.Next() {
		var r AttackSurfaceScopeRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.Target, &r.TargetType, &r.Verified, &r.VerificationToken, &r.VerifiedAt, &r.ExpiresAt, &r.RateLimitRPM, &r.CreatedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAttackSurfaceScope(ctx context.Context, orgID, id uuid.UUID) (AttackSurfaceScopeRecord, error) {
	var r AttackSurfaceScopeRecord
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, target, target_type, verified, verification_token, verified_at, expires_at, rate_limit_rpm, created_by, created_at
		FROM attack_surface_scopes WHERE org_id=$1 AND id=$2`, orgID, id,
	).Scan(&r.ID, &r.OrgID, &r.Target, &r.TargetType, &r.Verified, &r.VerificationToken, &r.VerifiedAt, &r.ExpiresAt, &r.RateLimitRPM, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) VerifyAttackSurfaceScope(ctx context.Context, orgID, id uuid.UUID, expiresAt *time.Time) (AttackSurfaceScopeRecord, error) {
	var r AttackSurfaceScopeRecord
	var err error
	if expiresAt != nil && !expiresAt.IsZero() {
		err = s.pool.QueryRow(ctx, `
			UPDATE attack_surface_scopes SET verified=true, verified_at=now(), expires_at=$3
			WHERE org_id=$1 AND id=$2
			RETURNING id, org_id, target, target_type, verified, verification_token, verified_at, expires_at, rate_limit_rpm, created_by, created_at`,
			orgID, id, *expiresAt,
		).Scan(&r.ID, &r.OrgID, &r.Target, &r.TargetType, &r.Verified, &r.VerificationToken, &r.VerifiedAt, &r.ExpiresAt, &r.RateLimitRPM, &r.CreatedBy, &r.CreatedAt)
	} else {
		err = s.pool.QueryRow(ctx, `
			UPDATE attack_surface_scopes SET verified=true, verified_at=now()
			WHERE org_id=$1 AND id=$2
			RETURNING id, org_id, target, target_type, verified, verification_token, verified_at, expires_at, rate_limit_rpm, created_by, created_at`,
			orgID, id,
		).Scan(&r.ID, &r.OrgID, &r.Target, &r.TargetType, &r.Verified, &r.VerificationToken, &r.VerifiedAt, &r.ExpiresAt, &r.RateLimitRPM, &r.CreatedBy, &r.CreatedAt)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) DeleteAttackSurfaceScope(ctx context.Context, orgID, id uuid.UUID) error {
	ct, err := s.pool.Exec(ctx, `DELETE FROM attack_surface_scopes WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateAttackSurfaceScan(ctx context.Context, rec AttackSurfaceScanRecord) (AttackSurfaceScanRecord, error) {
	if len(rec.Findings) == 0 {
		rec.Findings = json.RawMessage("[]")
	}
	if rec.Modules == nil {
		rec.Modules = []string{}
	}
	var out AttackSurfaceScanRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO attack_surface_scans (org_id, scope_id, target, modules, status, findings, report_markdown, finding_count, started_at, finished_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id, org_id, scope_id, target, modules, status, findings, report_markdown, finding_count, started_at, finished_at, created_by`,
		rec.OrgID, rec.ScopeID, rec.Target, rec.Modules, rec.Status, rec.Findings, rec.ReportMarkdown, rec.FindingCount, rec.StartedAt, rec.FinishedAt, rec.CreatedBy,
	).Scan(&out.ID, &out.OrgID, &out.ScopeID, &out.Target, &out.Modules, &out.Status, &out.Findings, &out.ReportMarkdown, &out.FindingCount, &out.StartedAt, &out.FinishedAt, &out.CreatedBy)
	return out, err
}

func (s *Store) ListAttackSurfaceScans(ctx context.Context, orgID uuid.UUID, limit int) ([]AttackSurfaceScanRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, scope_id, target, modules, status, findings, report_markdown, finding_count, started_at, finished_at, created_by
		FROM attack_surface_scans WHERE org_id=$1 ORDER BY finished_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackSurfaceScanRecord{}
	for rows.Next() {
		var r AttackSurfaceScanRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ScopeID, &r.Target, &r.Modules, &r.Status, &r.Findings, &r.ReportMarkdown, &r.FindingCount, &r.StartedAt, &r.FinishedAt, &r.CreatedBy); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAttackSurfaceScan(ctx context.Context, orgID, id uuid.UUID) (AttackSurfaceScanRecord, error) {
	var r AttackSurfaceScanRecord
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, scope_id, target, modules, status, findings, report_markdown, finding_count, started_at, finished_at, created_by
		FROM attack_surface_scans WHERE org_id=$1 AND id=$2`, orgID, id,
	).Scan(&r.ID, &r.OrgID, &r.ScopeID, &r.Target, &r.Modules, &r.Status, &r.Findings, &r.ReportMarkdown, &r.FindingCount, &r.StartedAt, &r.FinishedAt, &r.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}
