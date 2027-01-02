package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/pqc"
)

// PQCLiveProbeRecord persists one hybrid TLS probe observation.
type PQCLiveProbeRecord struct {
	ID            uuid.UUID  `json:"id"`
	OrgID         uuid.UUID  `json:"org_id"`
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	TLSVersion    string     `json:"tls_version"`
	CipherSuite   string     `json:"cipher_suite"`
	CurveID       int        `json:"curve_id"`
	CurveName     string     `json:"curve_name"`
	HybridPQC     bool       `json:"hybrid_pqc"`
	CertAlgorithm string     `json:"cert_algorithm"`
	CertBits      int        `json:"cert_bits"`
	CertNotAfter  *time.Time `json:"cert_not_after,omitempty"`
	Error         string     `json:"error,omitempty"`
	ProbedAt      time.Time  `json:"probed_at"`
}

func (s *Store) SavePQCLiveProbe(ctx context.Context, orgID uuid.UUID, res pqc.TLSProbeResult) (PQCLiveProbeRecord, error) {
	var rec PQCLiveProbeRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO pqc_live_probes (org_id, host, port, tls_version, cipher_suite, curve_id, curve_name, hybrid_pqc, cert_algorithm, cert_bits, cert_not_after, error, probed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING id, org_id, host, port, tls_version, cipher_suite, curve_id, curve_name, hybrid_pqc, cert_algorithm, cert_bits, cert_not_after, error, probed_at`,
		orgID, res.Host, res.Port, res.TLSVersion, res.CipherSuite, int(res.CurveID), res.CurveName, res.HybridPQC,
		res.CertAlgorithm, res.CertBits, res.CertNotAfter, res.Error, res.ProbedAt).Scan(
		&rec.ID, &rec.OrgID, &rec.Host, &rec.Port, &rec.TLSVersion, &rec.CipherSuite, &rec.CurveID, &rec.CurveName,
		&rec.HybridPQC, &rec.CertAlgorithm, &rec.CertBits, &rec.CertNotAfter, &rec.Error, &rec.ProbedAt)
	return rec, err
}

func (s *Store) ListPQCLiveProbes(ctx context.Context, orgID uuid.UUID, limit int) ([]PQCLiveProbeRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, host, port, tls_version, cipher_suite, curve_id, curve_name, hybrid_pqc, cert_algorithm, cert_bits, cert_not_after, error, probed_at
		FROM pqc_live_probes WHERE org_id = $1 ORDER BY probed_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PQCLiveProbeRecord{}
	for rows.Next() {
		var rec PQCLiveProbeRecord
		if err := rows.Scan(&rec.ID, &rec.OrgID, &rec.Host, &rec.Port, &rec.TLSVersion, &rec.CipherSuite, &rec.CurveID, &rec.CurveName,
			&rec.HybridPQC, &rec.CertAlgorithm, &rec.CertBits, &rec.CertNotAfter, &rec.Error, &rec.ProbedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *Store) ListPQCWatchItems(ctx context.Context, orgID uuid.UUID) ([]pqc.StandardWatchItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT standard_id, title, authority, status, effective_year, summary, source_url, updated_at
		FROM pqc_standards_watch WHERE org_id = $1 ORDER BY standard_id ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	overrides := []pqc.StandardWatchItem{}
	for rows.Next() {
		var item pqc.StandardWatchItem
		if err := rows.Scan(&item.StandardID, &item.Title, &item.Authority, &item.Status, &item.EffectiveYear, &item.Summary, &item.SourceURL, &item.UpdatedAt); err != nil {
			return nil, err
		}
		overrides = append(overrides, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return pqc.MergeStandardsWatch(overrides), nil
}

func (s *Store) UpsertPQCWatchItem(ctx context.Context, orgID uuid.UUID, item pqc.StandardWatchItem) (pqc.StandardWatchItem, error) {
	if item.Status == "" {
		item.Status = "tracking"
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO pqc_standards_watch (org_id, standard_id, title, authority, status, effective_year, summary, source_url, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
		ON CONFLICT (org_id, standard_id) DO UPDATE SET
			title = EXCLUDED.title, authority = EXCLUDED.authority, status = EXCLUDED.status,
			effective_year = EXCLUDED.effective_year, summary = EXCLUDED.summary,
			source_url = EXCLUDED.source_url, updated_at = now()
		RETURNING standard_id, title, authority, status, effective_year, summary, source_url, updated_at`,
		orgID, item.StandardID, item.Title, item.Authority, item.Status, item.EffectiveYear, item.Summary, item.SourceURL).Scan(
		&item.StandardID, &item.Title, &item.Authority, &item.Status, &item.EffectiveYear, &item.Summary, &item.SourceURL, &item.UpdatedAt)
	return item, err
}

// UserAIPreferences stores per-user opt-out and default AI preferences.
type UserAIPreferences struct {
	UserID         uuid.UUID `json:"user_id"`
	OrgID          uuid.UUID `json:"org_id"`
	AIOptOut       bool      `json:"ai_opt_out"`
	DefaultUseCase string    `json:"default_use_case"`
	PreferredModel string    `json:"preferred_model"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (s *Store) GetUserAIPreferences(ctx context.Context, orgID, userID uuid.UUID) (UserAIPreferences, error) {
	var p UserAIPreferences
	err := s.pool.QueryRow(ctx, `
		SELECT user_id, org_id, ai_opt_out, default_use_case, preferred_model, updated_at
		FROM user_ai_preferences WHERE org_id = $1 AND user_id = $2`, orgID, userID).Scan(
		&p.UserID, &p.OrgID, &p.AIOptOut, &p.DefaultUseCase, &p.PreferredModel, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserAIPreferences{UserID: userID, OrgID: orgID}, nil
	}
	return p, err
}

func (s *Store) UpsertUserAIPreferences(ctx context.Context, p UserAIPreferences) (UserAIPreferences, error) {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO user_ai_preferences (user_id, org_id, ai_opt_out, default_use_case, preferred_model, updated_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (user_id) DO UPDATE SET
			ai_opt_out = EXCLUDED.ai_opt_out, default_use_case = EXCLUDED.default_use_case,
			preferred_model = EXCLUDED.preferred_model, updated_at = now()
		RETURNING user_id, org_id, ai_opt_out, default_use_case, preferred_model, updated_at`,
		p.UserID, p.OrgID, p.AIOptOut, p.DefaultUseCase, p.PreferredModel).Scan(
		&p.UserID, &p.OrgID, &p.AIOptOut, &p.DefaultUseCase, &p.PreferredModel, &p.UpdatedAt)
	return p, err
}
