package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/livemon"
)

type MonitoredAsset struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	ProjectID          *uuid.UUID      `json:"project_id,omitempty"`
	Kind               string          `json:"kind"`
	Value              string          `json:"value"`
	Verified           bool            `json:"verified"`
	VerificationMethod string          `json:"verification_method"`
	VerificationToken  string          `json:"verification_token"`
	VerifiedBy         *uuid.UUID      `json:"verified_by,omitempty"`
	VerifiedAt         *time.Time      `json:"verified_at,omitempty"`
	ExpiresAt          *time.Time      `json:"expires_at,omitempty"`
	Metadata           json.RawMessage `json:"metadata"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

type AssetObservation struct {
	ID           uuid.UUID       `json:"id"`
	OrgID        uuid.UUID       `json:"org_id"`
	AssetID      uuid.UUID       `json:"asset_id"`
	CheckKind    string          `json:"check_kind"`
	Status       string          `json:"status"`
	Summary      string          `json:"summary"`
	FindingsJSON json.RawMessage `json:"findings_json"`
	SnapshotJSON json.RawMessage `json:"snapshot_json"`
	DriftDiff    json.RawMessage `json:"drift_diff"`
	ObservedAt   time.Time       `json:"observed_at"`
}

type SensorRegistration struct {
	ID           uuid.UUID       `json:"id"`
	OrgID        uuid.UUID       `json:"org_id"`
	Name         string          `json:"name"`
	Status       string          `json:"status"`
	PassiveOnly  bool            `json:"passive_only"`
	LastSeenAt   *time.Time      `json:"last_seen_at,omitempty"`
	HostMetadata json.RawMessage `json:"host_metadata"`
	CreatedAt    time.Time       `json:"created_at"`
}

type LiveAlert struct {
	ID                 uuid.UUID       `json:"id"`
	OrgID              uuid.UUID       `json:"org_id"`
	ProjectID          *uuid.UUID      `json:"project_id,omitempty"`
	AssetID            *uuid.UUID      `json:"asset_id,omitempty"`
	Severity           string          `json:"severity"`
	Title              string          `json:"title"`
	Confidence         string          `json:"confidence"`
	CorrelationChain   json.RawMessage `json:"correlation_chain"`
	ExpectedChangeNote string          `json:"expected_change_note"`
	Status             string          `json:"status"`
	CreatedAt          time.Time       `json:"created_at"`
}

func (s *Store) UpsertMonitoredAsset(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, kind, value, method, token string) (MonitoredAsset, error) {
	var a MonitoredAsset
	err := s.pool.QueryRow(ctx, `
		INSERT INTO monitored_assets (org_id, project_id, kind, value, verification_method, verification_token)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (org_id, kind, value) DO UPDATE SET
			project_id = COALESCE(EXCLUDED.project_id, monitored_assets.project_id),
			updated_at = now()
		RETURNING id, org_id, project_id, kind, value, verified, verification_method, verification_token, verified_by, verified_at, expires_at, metadata, created_at, updated_at`,
		orgID, projectID, kind, value, method, token).Scan(
		&a.ID, &a.OrgID, &a.ProjectID, &a.Kind, &a.Value, &a.Verified,
		&a.VerificationMethod, &a.VerificationToken, &a.VerifiedBy, &a.VerifiedAt,
		&a.ExpiresAt, &a.Metadata, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

func (s *Store) ListMonitoredAssets(ctx context.Context, orgID uuid.UUID) ([]MonitoredAsset, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, kind, value, verified, verification_method, verification_token, verified_by, verified_at, expires_at, metadata, created_at, updated_at
		FROM monitored_assets WHERE org_id = $1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonitoredAsset{}
	for rows.Next() {
		var a MonitoredAsset
		if err := rows.Scan(&a.ID, &a.OrgID, &a.ProjectID, &a.Kind, &a.Value, &a.Verified,
			&a.VerificationMethod, &a.VerificationToken, &a.VerifiedBy, &a.VerifiedAt,
			&a.ExpiresAt, &a.Metadata, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetMonitoredAsset(ctx context.Context, orgID, id uuid.UUID) (MonitoredAsset, error) {
	var a MonitoredAsset
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, project_id, kind, value, verified, verification_method, verification_token, verified_by, verified_at, expires_at, metadata, created_at, updated_at
		FROM monitored_assets WHERE org_id = $1 AND id = $2`, orgID, id).Scan(
		&a.ID, &a.OrgID, &a.ProjectID, &a.Kind, &a.Value, &a.Verified,
		&a.VerificationMethod, &a.VerificationToken, &a.VerifiedBy, &a.VerifiedAt,
		&a.ExpiresAt, &a.Metadata, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MonitoredAsset{}, ErrNotFound
	}
	return a, err
}

func (s *Store) VerifyMonitoredAsset(ctx context.Context, orgID, id, userID uuid.UUID, method string, expiresAt time.Time) (MonitoredAsset, error) {
	var a MonitoredAsset
	err := s.pool.QueryRow(ctx, `
		UPDATE monitored_assets
		SET verified = true, verification_method = $3, verified_by = $4, verified_at = now(), expires_at = $5, updated_at = now()
		WHERE org_id = $1 AND id = $2
		RETURNING id, org_id, project_id, kind, value, verified, verification_method, verification_token, verified_by, verified_at, expires_at, metadata, created_at, updated_at`,
		orgID, id, method, userID, expiresAt).Scan(
		&a.ID, &a.OrgID, &a.ProjectID, &a.Kind, &a.Value, &a.Verified,
		&a.VerificationMethod, &a.VerificationToken, &a.VerifiedBy, &a.VerifiedAt,
		&a.ExpiresAt, &a.Metadata, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MonitoredAsset{}, ErrNotFound
	}
	return a, err
}

func (s *Store) RecordAssetObservation(ctx context.Context, orgID, assetID uuid.UUID, checkKind, status, summary string, findings []livemon.Finding, snapshot map[string]any, drift any) (AssetObservation, error) {
	fJSON, _ := json.Marshal(findings)
	if len(fJSON) == 0 || string(fJSON) == "null" {
		fJSON = []byte("[]")
	}
	sJSON, _ := json.Marshal(snapshot)
	if len(sJSON) == 0 || string(sJSON) == "null" {
		sJSON = []byte("{}")
	}
	dJSON, _ := json.Marshal(drift)
	if len(dJSON) == 0 || string(dJSON) == "null" {
		dJSON = []byte("{}")
	}
	var o AssetObservation
	err := s.pool.QueryRow(ctx, `
		INSERT INTO asset_observations (org_id, asset_id, check_kind, status, summary, findings_json, snapshot_json, drift_diff)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb)
		RETURNING id, org_id, asset_id, check_kind, status, summary, findings_json, snapshot_json, drift_diff, observed_at`,
		orgID, assetID, checkKind, status, summary, string(fJSON), string(sJSON), string(dJSON)).Scan(
		&o.ID, &o.OrgID, &o.AssetID, &o.CheckKind, &o.Status, &o.Summary,
		&o.FindingsJSON, &o.SnapshotJSON, &o.DriftDiff, &o.ObservedAt)
	return o, err
}

func (s *Store) ListAssetObservations(ctx context.Context, orgID, assetID uuid.UUID, limit int) ([]AssetObservation, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, asset_id, check_kind, status, summary, findings_json, snapshot_json, drift_diff, observed_at
		FROM asset_observations WHERE org_id = $1 AND asset_id = $2 ORDER BY observed_at DESC LIMIT $3`, orgID, assetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetObservation{}
	for rows.Next() {
		var o AssetObservation
		if err := rows.Scan(&o.ID, &o.OrgID, &o.AssetID, &o.CheckKind, &o.Status, &o.Summary,
			&o.FindingsJSON, &o.SnapshotJSON, &o.DriftDiff, &o.ObservedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) RegisterSensor(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, name, tokenSHA256 string) (SensorRegistration, error) {
	var r SensorRegistration
	err := s.pool.QueryRow(ctx, `
		INSERT INTO sensor_registrations (org_id, name, token_sha256, created_by)
		VALUES ($1,$2,$3,$4)
		RETURNING id, org_id, name, status, passive_only, last_seen_at, host_metadata, created_at`,
		orgID, name, tokenSHA256, userID).Scan(
		&r.ID, &r.OrgID, &r.Name, &r.Status, &r.PassiveOnly, &r.LastSeenAt, &r.HostMetadata, &r.CreatedAt)
	return r, err
}

func (s *Store) ListSensors(ctx context.Context, orgID uuid.UUID) ([]SensorRegistration, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, name, status, passive_only, last_seen_at, host_metadata, created_at
		FROM sensor_registrations WHERE org_id = $1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SensorRegistration{}
	for rows.Next() {
		var r SensorRegistration
		if err := rows.Scan(&r.ID, &r.OrgID, &r.Name, &r.Status, &r.PassiveOnly, &r.LastSeenAt, &r.HostMetadata, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) LookupSensorByTokenHash(ctx context.Context, tokenSHA256 string) (SensorRegistration, error) {
	var r SensorRegistration
	err := s.pool.QueryRow(ctx, `
		UPDATE sensor_registrations SET last_seen_at = now()
		WHERE token_sha256 = $1 AND status = 'active'
		RETURNING id, org_id, name, status, passive_only, last_seen_at, host_metadata, created_at`, tokenSHA256).Scan(
		&r.ID, &r.OrgID, &r.Name, &r.Status, &r.PassiveOnly, &r.LastSeenAt, &r.HostMetadata, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SensorRegistration{}, ErrNotFound
	}
	return r, err
}

func (s *Store) CreateLiveAlert(ctx context.Context, orgID uuid.UUID, projectID, assetID *uuid.UUID, alert livemon.ExposedAlert) (LiveAlert, error) {
	chainJSON, _ := json.Marshal(alert.CorrelationChain)
	var a LiveAlert
	err := s.pool.QueryRow(ctx, `
		INSERT INTO live_alerts (org_id, project_id, asset_id, severity, title, confidence, correlation_chain, expected_change_note)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)
		RETURNING id, org_id, project_id, asset_id, severity, title, confidence, correlation_chain, expected_change_note, status, created_at`,
		orgID, projectID, assetID, alert.Severity, alert.Title, alert.Confidence, string(chainJSON), alert.ExpectedChangeNote).Scan(
		&a.ID, &a.OrgID, &a.ProjectID, &a.AssetID, &a.Severity, &a.Title, &a.Confidence,
		&a.CorrelationChain, &a.ExpectedChangeNote, &a.Status, &a.CreatedAt)
	return a, err
}

func (s *Store) ListLiveAlerts(ctx context.Context, orgID uuid.UUID, limit int) ([]LiveAlert, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, project_id, asset_id, severity, title, confidence, correlation_chain, expected_change_note, status, created_at
		FROM live_alerts WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LiveAlert{}
	for rows.Next() {
		var a LiveAlert
		if err := rows.Scan(&a.ID, &a.OrgID, &a.ProjectID, &a.AssetID, &a.Severity, &a.Title, &a.Confidence,
			&a.CorrelationChain, &a.ExpectedChangeNote, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
