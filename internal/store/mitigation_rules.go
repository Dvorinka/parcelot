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

// MitigationRule is one stored approval-gated virtual patch rule.
type MitigationRule struct {
	ID                 uuid.UUID         `json:"id"`
	OrgID              uuid.UUID         `json:"org_id"`
	ProjectID          *uuid.UUID        `json:"project_id,omitempty"`
	RuleID             int64             `json:"rule_id"`
	RuleName           string            `json:"rule_name"`
	VulnerabilityID    string            `json:"vulnerability_id"`
	PackageName        string            `json:"package_name"`
	Ecosystem          string            `json:"ecosystem,omitempty"`
	InstalledVersion   string            `json:"installed_version"`
	FixedVersion       string            `json:"fixed_version"`
	AffectedRange      string            `json:"affected_range,omitempty"`
	Engine             string            `json:"engine"`
	Mode               string            `json:"mode"`
	LogOnly            bool              `json:"log_only"`
	Target             string            `json:"target"`
	Pattern            string            `json:"pattern"`
	SecLang            string            `json:"seclang"`
	IngressAnnotations map[string]string `json:"ingress_annotations"`
	VersionEvidence    map[string]any    `json:"version_evidence"`
	Status             string            `json:"status"`
	Expired            bool              `json:"expired"`
	ExpiresAt          time.Time         `json:"expires_at"`
	RequestedBy        *uuid.UUID        `json:"requested_by,omitempty"`
	ApprovedBy         *uuid.UUID        `json:"approved_by,omitempty"`
	RevokedBy          *uuid.UUID        `json:"revoked_by,omitempty"`
	DecisionNote       string            `json:"decision_note,omitempty"`
	CreatedAt          time.Time         `json:"created_at"`
	ApprovedAt         *time.Time        `json:"approved_at,omitempty"`
	RevokedAt          *time.Time        `json:"revoked_at,omitempty"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

const mitigationRuleCols = `id, org_id, project_id, rule_id, rule_name, vulnerability_id, package_name, ecosystem,
	installed_version, fixed_version, affected_range, engine, mode, log_only, target, pattern, seclang,
	ingress_annotations, version_evidence, status, expires_at, requested_by, approved_by, revoked_by,
	decision_note, created_at, approved_at, revoked_at, updated_at`

func scanMitigationRule(row pgx.Row, now time.Time) (MitigationRule, error) {
	var r MitigationRule
	var annotations, evidence []byte
	err := row.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.RuleID, &r.RuleName, &r.VulnerabilityID, &r.PackageName, &r.Ecosystem,
		&r.InstalledVersion, &r.FixedVersion, &r.AffectedRange, &r.Engine, &r.Mode, &r.LogOnly, &r.Target, &r.Pattern, &r.SecLang,
		&annotations, &evidence, &r.Status, &r.ExpiresAt, &r.RequestedBy, &r.ApprovedBy, &r.RevokedBy,
		&r.DecisionNote, &r.CreatedAt, &r.ApprovedAt, &r.RevokedAt, &r.UpdatedAt)
	if err != nil {
		return MitigationRule{}, err
	}
	r.IngressAnnotations = map[string]string{}
	if len(annotations) > 0 {
		if err := json.Unmarshal(annotations, &r.IngressAnnotations); err != nil {
			return MitigationRule{}, fmt.Errorf("decode mitigation ingress annotations: %w", err)
		}
	}
	r.VersionEvidence = map[string]any{}
	if len(evidence) > 0 {
		if err := json.Unmarshal(evidence, &r.VersionEvidence); err != nil {
			return MitigationRule{}, fmt.Errorf("decode mitigation version evidence: %w", err)
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	r.Expired = !r.ExpiresAt.After(now)
	if r.Expired && (r.Status == "draft" || r.Status == "active") {
		r.Status = "expired"
	}
	return r, nil
}

// expireMitigationRules persists the time-based expiry transition for an org.
func (s *Store) expireMitigationRules(ctx context.Context, orgID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE mitigation_rules SET status='expired', updated_at=now()
		WHERE org_id=$1 AND status IN ('draft','active') AND expires_at <= now()`, orgID)
	return err
}

// CreateMitigationRule inserts a new draft rule.
func (s *Store) CreateMitigationRule(ctx context.Context, r MitigationRule) (MitigationRule, error) {
	if r.OrgID == uuid.Nil || r.RuleID <= 0 || r.VulnerabilityID == "" || r.Pattern == "" {
		return MitigationRule{}, errors.New("org, rule id, vulnerability id and pattern are required")
	}
	if r.Status == "" {
		r.Status = "draft"
	}
	annotations, err := json.Marshal(r.IngressAnnotations)
	if err != nil {
		return MitigationRule{}, err
	}
	evidence, err := json.Marshal(r.VersionEvidence)
	if err != nil {
		return MitigationRule{}, err
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO mitigation_rules
			(org_id, project_id, rule_id, rule_name, vulnerability_id, package_name, ecosystem,
			 installed_version, fixed_version, affected_range, engine, mode, log_only, target, pattern, seclang,
			 ingress_annotations, version_evidence, status, expires_at, requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
		RETURNING `+mitigationRuleCols,
		r.OrgID, r.ProjectID, r.RuleID, r.RuleName, r.VulnerabilityID, r.PackageName, r.Ecosystem,
		r.InstalledVersion, r.FixedVersion, r.AffectedRange, r.Engine, r.Mode, r.LogOnly, r.Target, r.Pattern, r.SecLang,
		annotations, evidence, r.Status, r.ExpiresAt, r.RequestedBy)
	return scanMitigationRule(row, time.Now().UTC())
}

// MitigationRuleFilter bounds a mitigation rule list query.
type MitigationRuleFilter struct {
	ProjectID *uuid.UUID
	Status    string
	Limit     int
}

// ListMitigationRules returns rules newest first, with time-expired rules
// transitioned to expired.
func (s *Store) ListMitigationRules(ctx context.Context, orgID uuid.UUID, filter MitigationRuleFilter) ([]MitigationRule, error) {
	if err := s.expireMitigationRules(ctx, orgID); err != nil {
		return nil, err
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	args := []any{orgID}
	where := "org_id=$1"
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND (project_id=$%d OR project_id IS NULL)", len(args))
	}
	if filter.Status != "" {
		args = append(args, filter.Status)
		where += fmt.Sprintf(" AND status=$%d", len(args))
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `SELECT `+mitigationRuleCols+` FROM mitigation_rules WHERE `+where+fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := []MitigationRule{}
	for rows.Next() {
		r, err := scanMitigationRule(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetMitigationRule returns one rule for an organization.
func (s *Store) GetMitigationRule(ctx context.Context, orgID, id uuid.UUID) (MitigationRule, error) {
	if err := s.expireMitigationRules(ctx, orgID); err != nil {
		return MitigationRule{}, err
	}
	row := s.pool.QueryRow(ctx, `SELECT `+mitigationRuleCols+` FROM mitigation_rules WHERE org_id=$1 AND id=$2`, orgID, id)
	r, err := scanMitigationRule(row, time.Now().UTC())
	if errors.Is(err, pgx.ErrNoRows) {
		return MitigationRule{}, ErrNotFound
	}
	return r, err
}

// ApproveMitigationRule activates a draft rule after dual-control approval.
// Self-approval, expired drafts and already-decided rules fail closed.
func (s *Store) ApproveMitigationRule(ctx context.Context, orgID, id, approverID uuid.UUID, note string, now time.Time) (MitigationRule, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := s.expireMitigationRules(ctx, orgID); err != nil {
		return MitigationRule{}, err
	}
	existing, err := s.GetMitigationRule(ctx, orgID, id)
	if err != nil {
		return MitigationRule{}, err
	}
	if existing.Status != "draft" {
		return MitigationRule{}, fmt.Errorf("%w: rule status is %s", ErrConflict, existing.Status)
	}
	if !existing.ExpiresAt.After(now) {
		return MitigationRule{}, fmt.Errorf("%w: rule has expired", ErrConflict)
	}
	if existing.RequestedBy != nil && *existing.RequestedBy == approverID {
		return MitigationRule{}, fmt.Errorf("%w: requester cannot approve their own mitigation rule", ErrConflict)
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE mitigation_rules SET status='active', approved_by=$3, approved_at=$4,
			decision_note=$5, updated_at=now()
		WHERE org_id=$1 AND id=$2 AND status='draft'
		RETURNING `+mitigationRuleCols, orgID, id, approverID, now, note)
	r, err := scanMitigationRule(row, now)
	if errors.Is(err, pgx.ErrNoRows) {
		return MitigationRule{}, fmt.Errorf("%w: rule is no longer draft", ErrConflict)
	}
	return r, err
}

// RevokeMitigationRule stops a draft or active rule.
func (s *Store) RevokeMitigationRule(ctx context.Context, orgID, id, userID uuid.UUID, note string, now time.Time) (MitigationRule, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	row := s.pool.QueryRow(ctx, `
		UPDATE mitigation_rules SET status='revoked', revoked_by=$3, revoked_at=$4,
			decision_note=CASE WHEN $5 = '' THEN decision_note ELSE $5 END, updated_at=now()
		WHERE org_id=$1 AND id=$2 AND status IN ('draft','active')
		RETURNING `+mitigationRuleCols, orgID, id, userID, now, note)
	r, err := scanMitigationRule(row, now)
	if errors.Is(err, pgx.ErrNoRows) {
		return MitigationRule{}, fmt.Errorf("%w: rule is not draft or active", ErrConflict)
	}
	return r, err
}
