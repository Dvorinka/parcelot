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

	"github.com/dvorinka/parcelot/internal/risk"
)

// RiskSignal aliases the shared typed signal contract for store callers.
type RiskSignal = risk.Signal

// RiskSignalFilter bounds a risk-signal list read to one organization.
type RiskSignalFilter struct {
	SubjectType string
	SubjectKey  string
	SignalID    string
	Limit       int
	Offset      int
}

// UpsertRiskSignal creates or replaces one signal and its evidence links inside
// one transaction. The unique key is (org, subject_type, subject_key,
// signal_id, signal_version).
func (s *Store) UpsertRiskSignal(ctx context.Context, orgID uuid.UUID, in risk.Signal) (risk.Signal, error) {
	sig := in
	sig.OrgID = orgID
	if sig.ObservedAt.IsZero() {
		sig.ObservedAt = time.Now().UTC()
	}
	if err := sig.NormalizeAndValidate(); err != nil {
		return risk.Signal{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	detail, err := json.Marshal(sig.Detail)
	if err != nil {
		return risk.Signal{}, fmt.Errorf("marshal signal detail: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return risk.Signal{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id uuid.UUID
	var createdAt, updatedAt time.Time
	if err := tx.QueryRow(ctx, `
		INSERT INTO risk_signals (org_id, signal_id, signal_version, subject_type, subject_key,
			severity, confidence, title, explanation, license, detail, observed_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (org_id, subject_type, subject_key, signal_id, signal_version) DO UPDATE SET
			severity=EXCLUDED.severity, confidence=EXCLUDED.confidence, title=EXCLUDED.title,
			explanation=EXCLUDED.explanation, license=EXCLUDED.license, detail=EXCLUDED.detail,
			observed_at=EXCLUDED.observed_at, expires_at=EXCLUDED.expires_at, updated_at=now()
		RETURNING id, created_at, updated_at`,
		orgID, sig.SignalID, sig.SignalVersion, sig.SubjectType, sig.SubjectKey,
		sig.Severity, sig.Confidence, sig.Title, sig.Explanation, sig.License, detail, sig.ObservedAt, sig.ExpiresAt,
	).Scan(&id, &createdAt, &updatedAt); err != nil {
		return risk.Signal{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM risk_signal_evidence WHERE signal_id=$1`, id); err != nil {
		return risk.Signal{}, err
	}
	for i := range sig.Evidence {
		link := &sig.Evidence[i]
		if err := tx.QueryRow(ctx, `
			INSERT INTO risk_signal_evidence (signal_id, org_id, evidence_type, evidence_ref, description, sha256)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, created_at`,
			id, orgID, link.EvidenceType, link.EvidenceRef, link.Description, link.SHA256,
		).Scan(&link.ID, &link.CreatedAt); err != nil {
			return risk.Signal{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return risk.Signal{}, err
	}
	sig.ID = id
	sig.CreatedAt = createdAt
	sig.UpdatedAt = updatedAt
	return sig, nil
}

// ListRiskSignals returns bounded org-scoped signals newest-observed first.
func (s *Store) ListRiskSignals(ctx context.Context, orgID uuid.UUID, filter RiskSignalFilter) ([]risk.Signal, int, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	} else if limit > 200 {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	conds := []string{"org_id=$1"}
	args := []any{orgID}
	if value := strings.ToLower(strings.TrimSpace(filter.SubjectType)); value != "" {
		if !risk.ValidSubjectType(value) {
			return nil, 0, fmt.Errorf("%w: unsupported subject_type %q", ErrInvalid, value)
		}
		args = append(args, value)
		conds = append(conds, fmt.Sprintf("subject_type=$%d", len(args)))
	}
	if value := strings.TrimSpace(filter.SubjectKey); value != "" {
		args = append(args, value)
		conds = append(conds, fmt.Sprintf("subject_key=$%d", len(args)))
	}
	if value := strings.TrimSpace(filter.SignalID); value != "" {
		args = append(args, value)
		conds = append(conds, fmt.Sprintf("signal_id=$%d", len(args)))
	}
	where := strings.Join(conds, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM risk_signals WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT id, org_id, signal_id, signal_version, subject_type, subject_key, severity, confidence,
			title, explanation, license, detail, observed_at, expires_at, created_at, updated_at
		FROM risk_signals WHERE %s
		ORDER BY observed_at DESC, signal_id, subject_key, signal_version
		LIMIT $%d OFFSET $%d`, where, len(pageArgs)-1, len(pageArgs)), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []risk.Signal{}
	ids := []uuid.UUID{}
	for rows.Next() {
		var sig risk.Signal
		var detail []byte
		if err := rows.Scan(&sig.ID, &sig.OrgID, &sig.SignalID, &sig.SignalVersion, &sig.SubjectType, &sig.SubjectKey,
			&sig.Severity, &sig.Confidence, &sig.Title, &sig.Explanation, &sig.License, &detail,
			&sig.ObservedAt, &sig.ExpiresAt, &sig.CreatedAt, &sig.UpdatedAt); err != nil {
			return nil, 0, err
		}
		if len(detail) > 0 {
			if err := json.Unmarshal(detail, &sig.Detail); err != nil {
				return nil, 0, fmt.Errorf("decode risk signal detail: %w", err)
			}
		}
		if sig.Detail == nil {
			sig.Detail = map[string]any{}
		}
		sig.Evidence = []risk.EvidenceLink{}
		out = append(out, sig)
		ids = append(ids, sig.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(ids) == 0 {
		return out, total, nil
	}
	evidenceRows, err := s.pool.Query(ctx, `
		SELECT signal_id, id, evidence_type, evidence_ref, description, sha256, created_at
		FROM risk_signal_evidence
		WHERE org_id=$1 AND signal_id = ANY($2::uuid[])
		ORDER BY signal_id, created_at, evidence_type, evidence_ref`, orgID, ids)
	if err != nil {
		return nil, 0, err
	}
	defer evidenceRows.Close()
	bySignal := make(map[uuid.UUID][]risk.EvidenceLink, len(ids))
	for evidenceRows.Next() {
		var signalID uuid.UUID
		var link risk.EvidenceLink
		if err := evidenceRows.Scan(&signalID, &link.ID, &link.EvidenceType, &link.EvidenceRef, &link.Description, &link.SHA256, &link.CreatedAt); err != nil {
			return nil, 0, err
		}
		bySignal[signalID] = append(bySignal[signalID], link)
	}
	if err := evidenceRows.Err(); err != nil {
		return nil, 0, err
	}
	for i := range out {
		if links := bySignal[out[i].ID]; links != nil {
			out[i].Evidence = links
		}
	}
	return out, total, nil
}

// RiskSignalByID returns one signal with its evidence links.
func (s *Store) RiskSignalByID(ctx context.Context, orgID, id uuid.UUID) (risk.Signal, error) {
	var sig risk.Signal
	var detail []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, signal_id, signal_version, subject_type, subject_key, severity, confidence,
			title, explanation, license, detail, observed_at, expires_at, created_at, updated_at
		FROM risk_signals WHERE org_id=$1 AND id=$2`, orgID, id).Scan(
		&sig.ID, &sig.OrgID, &sig.SignalID, &sig.SignalVersion, &sig.SubjectType, &sig.SubjectKey,
		&sig.Severity, &sig.Confidence, &sig.Title, &sig.Explanation, &sig.License, &detail,
		&sig.ObservedAt, &sig.ExpiresAt, &sig.CreatedAt, &sig.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return risk.Signal{}, ErrNotFound
	}
	if err != nil {
		return risk.Signal{}, err
	}
	if len(detail) > 0 {
		if err := json.Unmarshal(detail, &sig.Detail); err != nil {
			return risk.Signal{}, fmt.Errorf("decode risk signal detail: %w", err)
		}
	}
	if sig.Detail == nil {
		sig.Detail = map[string]any{}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, evidence_type, evidence_ref, description, sha256, created_at
		FROM risk_signal_evidence WHERE org_id=$1 AND signal_id=$2
		ORDER BY created_at, evidence_type, evidence_ref`, orgID, id)
	if err != nil {
		return risk.Signal{}, err
	}
	defer rows.Close()
	sig.Evidence = []risk.EvidenceLink{}
	for rows.Next() {
		var link risk.EvidenceLink
		if err := rows.Scan(&link.ID, &link.EvidenceType, &link.EvidenceRef, &link.Description, &link.SHA256, &link.CreatedAt); err != nil {
			return risk.Signal{}, err
		}
		sig.Evidence = append(sig.Evidence, link)
	}
	return sig, rows.Err()
}
