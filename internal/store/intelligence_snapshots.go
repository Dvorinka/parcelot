package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IntelligenceSnapshot is one stored signed intelligence snapshot.
type IntelligenceSnapshot struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	SnapshotID     string          `json:"snapshot_id"`
	Schema         string          `json:"schema"`
	BundleType     string          `json:"bundle_type"`
	BaseSnapshotID string          `json:"base_snapshot_id,omitempty"`
	KeyID          string          `json:"key_id"`
	ManifestSHA256 string          `json:"manifest_sha256"`
	Signature      string          `json:"signature"`
	SourceCount    int             `json:"source_count"`
	Manifest       json.RawMessage `json:"manifest"`
	Status         string          `json:"status"`
	CreatedBy      *uuid.UUID      `json:"created_by,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	AppliedAt      *time.Time      `json:"applied_at,omitempty"`
}

// IntelligenceSnapshotRef is the compact snapshot reference attached to
// findings and reports.
type IntelligenceSnapshotRef struct {
	SnapshotID     string     `json:"snapshot_id"`
	BundleType     string     `json:"bundle_type"`
	BaseSnapshotID string     `json:"base_snapshot_id,omitempty"`
	KeyID          string     `json:"key_id"`
	SourceCount    int        `json:"source_count"`
	CreatedAt      time.Time  `json:"created_at"`
	AppliedAt      *time.Time `json:"applied_at,omitempty"`
}

// Ref returns the compact summary attached to findings/reports.
func (s IntelligenceSnapshot) Ref() IntelligenceSnapshotRef {
	return IntelligenceSnapshotRef{
		SnapshotID:     s.SnapshotID,
		BundleType:     s.BundleType,
		BaseSnapshotID: s.BaseSnapshotID,
		KeyID:          s.KeyID,
		SourceCount:    s.SourceCount,
		CreatedAt:      s.CreatedAt,
		AppliedAt:      s.AppliedAt,
	}
}

// RecordIntelligenceSnapshot inserts or updates a snapshot row. Importing an
// already applied snapshot is idempotent; an exported snapshot stays
// exported unless the same snapshot id is later applied.
func (s *Store) RecordIntelligenceSnapshot(ctx context.Context, snap IntelligenceSnapshot) (IntelligenceSnapshot, error) {
	if snap.OrgID == uuid.Nil || snap.SnapshotID == "" || len(snap.Manifest) == 0 {
		return IntelligenceSnapshot{}, errors.New("org, snapshot id and manifest are required")
	}
	if len(snap.ManifestSHA256) != 64 {
		return IntelligenceSnapshot{}, errors.New("manifest sha256 must be 64 hex characters")
	}
	var status string
	if snap.Status == "" {
		status = "exported"
	} else {
		status = snap.Status
	}
	if status != "exported" && status != "applied" {
		return IntelligenceSnapshot{}, errors.New("snapshot status must be exported or applied")
	}
	if snap.SourceCount == 0 {
		var count struct {
			Sources []json.RawMessage `json:"sources"`
		}
		if err := json.Unmarshal(snap.Manifest, &count); err == nil {
			snap.SourceCount = len(count.Sources)
		}
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO intelligence_snapshots
			(org_id, snapshot_id, schema, bundle_type, base_snapshot_id, key_id, manifest_sha256, signature, source_count, manifest, status, created_by, applied_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,
			CASE WHEN $11='applied' THEN now() ELSE NULL END)
		ON CONFLICT (org_id, snapshot_id) DO UPDATE SET
			status = CASE WHEN intelligence_snapshots.status='applied' THEN 'applied' ELSE EXCLUDED.status END,
			applied_at = CASE WHEN intelligence_snapshots.status='applied' THEN intelligence_snapshots.applied_at ELSE EXCLUDED.applied_at END
		RETURNING `+intelligenceSnapshotCols,
		snap.OrgID, snap.SnapshotID, snap.Schema, snap.BundleType, snap.BaseSnapshotID,
		snap.KeyID, snap.ManifestSHA256, snap.Signature, snap.SourceCount, snap.Manifest, status, snap.CreatedBy)
	return scanIntelligenceSnapshot(row)
}

const intelligenceSnapshotCols = `id, org_id, snapshot_id, schema, bundle_type, base_snapshot_id, key_id,
	manifest_sha256, signature, source_count, manifest, status, created_by, created_at, applied_at`

func scanIntelligenceSnapshot(row pgx.Row) (IntelligenceSnapshot, error) {
	var s IntelligenceSnapshot
	var manifest []byte
	err := row.Scan(&s.ID, &s.OrgID, &s.SnapshotID, &s.Schema, &s.BundleType, &s.BaseSnapshotID,
		&s.KeyID, &s.ManifestSHA256, &s.Signature, &s.SourceCount, &manifest, &s.Status, &s.CreatedBy, &s.CreatedAt, &s.AppliedAt)
	if err != nil {
		return IntelligenceSnapshot{}, err
	}
	s.Manifest = manifest
	return s, nil
}

// GetIntelligenceSnapshot returns one snapshot by snapshot id for an
// organization.
func (s *Store) GetIntelligenceSnapshot(ctx context.Context, orgID uuid.UUID, snapshotID string) (IntelligenceSnapshot, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+intelligenceSnapshotCols+` FROM intelligence_snapshots WHERE org_id=$1 AND snapshot_id=$2`, orgID, snapshotID)
	snap, err := scanIntelligenceSnapshot(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceSnapshot{}, ErrNotFound
	}
	return snap, err
}

// ListIntelligenceSnapshots returns recent snapshots newest first.
func (s *Store) ListIntelligenceSnapshots(ctx context.Context, orgID uuid.UUID, limit int) ([]IntelligenceSnapshot, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT `+intelligenceSnapshotCols+` FROM intelligence_snapshots WHERE org_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceSnapshot{}
	for rows.Next() {
		snap, err := scanIntelligenceSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

// LatestAppliedIntelligenceSnapshot returns the most recently applied signed
// snapshot for an organization.
func (s *Store) LatestAppliedIntelligenceSnapshot(ctx context.Context, orgID uuid.UUID) (IntelligenceSnapshot, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+intelligenceSnapshotCols+` FROM intelligence_snapshots
		WHERE org_id=$1 AND status='applied'
		ORDER BY applied_at DESC NULLS LAST, created_at DESC, id DESC LIMIT 1`, orgID)
	snap, err := scanIntelligenceSnapshot(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return IntelligenceSnapshot{}, ErrNotFound
	}
	return snap, err
}

// LatestIntelligenceSnapshotRef returns the compact latest applied snapshot
// reference when one exists.
func (s *Store) LatestIntelligenceSnapshotRef(ctx context.Context, orgID uuid.UUID) *IntelligenceSnapshotRef {
	snap, err := s.LatestAppliedIntelligenceSnapshot(ctx, orgID)
	if err != nil {
		return nil
	}
	ref := snap.Ref()
	return &ref
}
