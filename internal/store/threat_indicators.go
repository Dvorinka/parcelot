package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/threatioc"
)

type ThreatIndicatorFeedRecord struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	Name              string     `json:"name"`
	SourceURL         string     `json:"source_url"`
	License           string     `json:"license"`
	Attribution       string     `json:"attribution"`
	FreshnessSLOHours int        `json:"freshness_slo_hours"`
	LastSyncedAt      *time.Time `json:"last_synced_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

type ThreatIndicatorRecord struct {
	ID            uuid.UUID       `json:"id"`
	OrgID         uuid.UUID       `json:"org_id"`
	FeedID        uuid.UUID       `json:"feed_id"`
	FeedName      string          `json:"feed_name,omitempty"`
	License       string          `json:"license,omitempty"`
	Attribution   string          `json:"attribution,omitempty"`
	IndicatorType string          `json:"indicator_type"`
	Value         string          `json:"value"`
	Confidence    string          `json:"confidence"`
	Severity      string          `json:"severity"`
	Description   string          `json:"description"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
	Provenance    json.RawMessage `json:"provenance"`
	Stale         bool            `json:"stale"`
	CreatedAt     time.Time       `json:"created_at"`
}

type ThreatIndicatorMatchRecord struct {
	ID             uuid.UUID       `json:"id"`
	OrgID          uuid.UUID       `json:"org_id"`
	ProjectID      uuid.UUID       `json:"project_id"`
	IndicatorID    uuid.UUID       `json:"indicator_id"`
	IndicatorType  string          `json:"indicator_type"`
	IndicatorValue string          `json:"indicator_value"`
	FilePath       string          `json:"file_path"`
	LineNumber     int             `json:"line_number"`
	Severity       string          `json:"severity"`
	Confidence     string          `json:"confidence"`
	Stale          bool            `json:"stale"`
	FeedName       string          `json:"feed_name"`
	Evidence       json.RawMessage `json:"evidence"`
	MatchedAt      time.Time       `json:"matched_at"`
}

func (s *Store) UpsertThreatIndicatorFeed(ctx context.Context, f ThreatIndicatorFeedRecord) (ThreatIndicatorFeedRecord, error) {
	if f.FreshnessSLOHours <= 0 {
		f.FreshnessSLOHours = 24
	}
	var out ThreatIndicatorFeedRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO threat_indicator_feeds (org_id, name, source_url, license, attribution, freshness_slo_hours, last_synced_at)
		VALUES ($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (org_id, name) DO UPDATE SET
			source_url=EXCLUDED.source_url,
			license=EXCLUDED.license,
			attribution=EXCLUDED.attribution,
			freshness_slo_hours=EXCLUDED.freshness_slo_hours,
			last_synced_at=now()
		RETURNING id, org_id, name, source_url, license, attribution, freshness_slo_hours, last_synced_at, created_at`,
		f.OrgID, strings.TrimSpace(f.Name), strings.TrimSpace(f.SourceURL),
		strings.TrimSpace(f.License), strings.TrimSpace(f.Attribution), f.FreshnessSLOHours,
	).Scan(&out.ID, &out.OrgID, &out.Name, &out.SourceURL, &out.License, &out.Attribution, &out.FreshnessSLOHours, &out.LastSyncedAt, &out.CreatedAt)
	return out, err
}

func (s *Store) ListThreatIndicatorFeeds(ctx context.Context, orgID uuid.UUID) ([]ThreatIndicatorFeedRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, name, source_url, license, attribution, freshness_slo_hours, last_synced_at, created_at
		FROM threat_indicator_feeds WHERE org_id=$1 ORDER BY name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ThreatIndicatorFeedRecord{}
	for rows.Next() {
		var r ThreatIndicatorFeedRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.Name, &r.SourceURL, &r.License, &r.Attribution, &r.FreshnessSLOHours, &r.LastSyncedAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteThreatIndicatorFeed(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM threat_indicator_feeds WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpsertThreatIndicators(ctx context.Context, orgID, feedID uuid.UUID, items []ThreatIndicatorRecord) (int, error) {
	var exists int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM threat_indicator_feeds WHERE org_id=$1 AND id=$2`, orgID, feedID).Scan(&exists); err != nil {
		return 0, err
	}
	if exists == 0 {
		return 0, ErrNotFound
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	count := 0
	for _, it := range items {
		prov := it.Provenance
		if len(prov) == 0 {
			prov = json.RawMessage(`{}`)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO threat_indicators (org_id, feed_id, indicator_type, value, confidence, severity, description, expires_at, provenance)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (org_id, feed_id, indicator_type, value) DO UPDATE SET
				confidence=EXCLUDED.confidence,
				severity=EXCLUDED.severity,
				description=EXCLUDED.description,
				expires_at=EXCLUDED.expires_at,
				provenance=EXCLUDED.provenance`,
			orgID, feedID, strings.ToLower(strings.TrimSpace(it.IndicatorType)), strings.ToLower(strings.TrimSpace(it.Value)),
			strings.ToLower(strings.TrimSpace(it.Confidence)), strings.ToUpper(strings.TrimSpace(it.Severity)),
			strings.TrimSpace(it.Description), it.ExpiresAt, string(prov),
		); err != nil {
			return 0, err
		}
		count++
	}
	if _, err := tx.Exec(ctx, `UPDATE threat_indicator_feeds SET last_synced_at=now() WHERE org_id=$1 AND id=$2`, orgID, feedID); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) ListThreatIndicators(ctx context.Context, orgID uuid.UUID, feedID *uuid.UUID, indType string, limit int) ([]ThreatIndicatorRecord, error) {
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	args := []any{orgID}
	where := "i.org_id = $1"
	if feedID != nil && *feedID != uuid.Nil {
		args = append(args, *feedID)
		where += fmt.Sprintf(" AND i.feed_id = $%d", len(args))
	}
	if v := strings.ToLower(strings.TrimSpace(indType)); v != "" {
		args = append(args, v)
		where += fmt.Sprintf(" AND i.indicator_type = $%d", len(args))
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT i.id, i.org_id, i.feed_id, f.name, f.license, f.attribution, i.indicator_type, i.value, i.confidence, i.severity, i.description, i.expires_at, i.provenance, i.created_at
		FROM threat_indicators i
		JOIN threat_indicator_feeds f ON f.id = i.feed_id
		WHERE %s
		ORDER BY i.created_at DESC
		LIMIT $%d`, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := []ThreatIndicatorRecord{}
	for rows.Next() {
		var r ThreatIndicatorRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.FeedID, &r.FeedName, &r.License, &r.Attribution, &r.IndicatorType, &r.Value, &r.Confidence, &r.Severity, &r.Description, &r.ExpiresAt, &r.Provenance, &r.CreatedAt); err != nil {
			return nil, err
		}
		if r.ExpiresAt != nil && now.After(*r.ExpiresAt) {
			r.Stale = true
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) LoadThreatIndicatorEntries(ctx context.Context, orgID uuid.UUID) ([]threatioc.IndicatorEntry, error) {
	rows, err := s.ListThreatIndicators(ctx, orgID, nil, "", 5000)
	if err != nil {
		return nil, err
	}
	entries := make([]threatioc.IndicatorEntry, 0, len(rows))
	for _, r := range rows {
		var prov map[string]any
		_ = json.Unmarshal(r.Provenance, &prov)
		entries = append(entries, threatioc.IndicatorEntry{
			ID: r.ID.String(), FeedID: r.FeedID.String(), FeedName: r.FeedName,
			License: r.License, Attribution: r.Attribution, Type: r.IndicatorType,
			Value: r.Value, Confidence: r.Confidence, Severity: r.Severity,
			Description: r.Description, ExpiresAt: r.ExpiresAt, Provenance: prov,
		})
	}
	return entries, nil
}

func (s *Store) RecordThreatIndicatorMatches(ctx context.Context, orgID, projectID uuid.UUID, matches []threatioc.MatchRecord) ([]ThreatIndicatorMatchRecord, error) {
	out := make([]ThreatIndicatorMatchRecord, 0, len(matches))
	for _, m := range matches {
		indID, err := uuid.Parse(m.IndicatorID)
		if err != nil {
			return nil, errors.New("invalid indicator id")
		}
		evRaw, _ := json.Marshal(m.Evidence)
		var rec ThreatIndicatorMatchRecord
		if err := s.pool.QueryRow(ctx, `
			INSERT INTO threat_indicator_matches (org_id, project_id, indicator_id, indicator_type, indicator_value, file_path, line_number, severity, confidence, stale, feed_name, evidence)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			RETURNING id, org_id, project_id, indicator_id, indicator_type, indicator_value, file_path, line_number, severity, confidence, stale, feed_name, evidence, matched_at`,
			orgID, projectID, indID, m.Type, m.Value, m.FilePath, m.LineNumber, m.Severity, m.Confidence, m.Stale, m.FeedName, string(evRaw),
		).Scan(&rec.ID, &rec.OrgID, &rec.ProjectID, &rec.IndicatorID, &rec.IndicatorType, &rec.IndicatorValue, &rec.FilePath, &rec.LineNumber, &rec.Severity, &rec.Confidence, &rec.Stale, &rec.FeedName, &rec.Evidence, &rec.MatchedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *Store) ListThreatIndicatorMatches(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, indType string, stale *bool, limit int) ([]ThreatIndicatorMatchRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	args := []any{orgID}
	where := "m.org_id = $1"
	if projectID != nil && *projectID != uuid.Nil {
		args = append(args, *projectID)
		where += fmt.Sprintf(" AND m.project_id = $%d", len(args))
	}
	if v := strings.ToLower(strings.TrimSpace(indType)); v != "" {
		args = append(args, v)
		where += fmt.Sprintf(" AND m.indicator_type = $%d", len(args))
	}
	if stale != nil {
		args = append(args, *stale)
		where += fmt.Sprintf(" AND m.stale = $%d", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "m.project_id", where, args)
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT m.id, m.org_id, m.project_id, m.indicator_id, m.indicator_type, m.indicator_value, m.file_path, m.line_number, m.severity, m.confidence, m.stale, m.feed_name, m.evidence, m.matched_at
		FROM threat_indicator_matches m
		WHERE %s
		ORDER BY m.matched_at DESC
		LIMIT $%d`, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ThreatIndicatorMatchRecord{}
	for rows.Next() {
		var r ThreatIndicatorMatchRecord
		if err := rows.Scan(&r.ID, &r.OrgID, &r.ProjectID, &r.IndicatorID, &r.IndicatorType, &r.IndicatorValue, &r.FilePath, &r.LineNumber, &r.Severity, &r.Confidence, &r.Stale, &r.FeedName, &r.Evidence, &r.MatchedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
