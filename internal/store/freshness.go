package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
)

// FreshnessSignals collects the latest successful sync timestamps needed to
// show honest staleness for external feeds, mirrors, registries and integrations.
type FreshnessSignals struct {
	IntelligenceLastSuccess  map[string]time.Time
	OSVMirrorLastSync        *time.Time
	OSVMirrorRecords         int
	EOLObservedAt            *time.Time
	ScorecardObservedAt      *time.Time
	ReleaseMetaLastFetchedAt *time.Time
	ReleaseMetaCount         int
	ForgeLastSync            map[string]*time.Time
	NotificationLastSuccess  *time.Time
	NotificationDestinations int
	UpdateLastSuccess        *time.Time
}

// IntelligenceLastSuccesses maps an intelligence source key to its most recent
// recorded successful sync event.
func (s *Store) IntelligenceLastSuccesses(ctx context.Context, orgID uuid.UUID) (map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT subject, max(created_at)
		FROM audit_events
		WHERE org_id=$1 AND action='intelligence.synced'
		GROUP BY subject`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var subject string
		var at time.Time
		if err := rows.Scan(&subject, &at); err != nil {
			return nil, err
		}
		key, _, _ := strings.Cut(subject, ":")
		if key == "" {
			continue
		}
		if prev, ok := out[key]; !ok || at.After(prev) {
			out[key] = at
		}
	}
	return out, rows.Err()
}

// FreshnessSignals returns the latest successful sync evidence for one org.
func (s *Store) FreshnessSignals(ctx context.Context, orgID uuid.UUID) (FreshnessSignals, error) {
	out := FreshnessSignals{
		IntelligenceLastSuccess: map[string]time.Time{},
		ForgeLastSync:           map[string]*time.Time{},
	}
	successes, err := s.IntelligenceLastSuccesses(ctx, orgID)
	if err != nil {
		return FreshnessSignals{}, err
	}
	out.IntelligenceLastSuccess = successes

	if err := s.pool.QueryRow(ctx, `
		SELECT max(last_synced_at), COALESCE(sum(record_count), 0)::int
		FROM osv_mirror_ecosystems
		WHERE status='ready' AND record_count > 0`).Scan(&out.OSVMirrorLastSync, &out.OSVMirrorRecords); err != nil {
		return FreshnessSignals{}, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT signal_kind, max(observed_at)
		FROM project_supply_chain_signals
		WHERE org_id=$1 AND signal_kind IN ('eol_runtime','scorecard')
		GROUP BY signal_kind`, orgID)
	if err != nil {
		return FreshnessSignals{}, err
	}
	for rows.Next() {
		var kind string
		var observed *time.Time
		if err := rows.Scan(&kind, &observed); err != nil {
			rows.Close()
			return FreshnessSignals{}, err
		}
		switch kind {
		case "eol_runtime":
			out.EOLObservedAt = observed
		case "scorecard":
			out.ScorecardObservedAt = observed
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return FreshnessSignals{}, err
	}
	rows.Close()

	if err := s.pool.QueryRow(ctx, `
		SELECT max(fetched_at), count(*)::int FROM package_release_meta`).
		Scan(&out.ReleaseMetaLastFetchedAt, &out.ReleaseMetaCount); err != nil {
		return FreshnessSignals{}, err
	}

	connRows, err := s.pool.Query(ctx, `
		SELECT provider, max(COALESCE(last_sync_at, last_checked_at))
		FROM connections
		WHERE org_id=$1 AND status <> 'disconnected'
		GROUP BY provider`, orgID)
	if err != nil {
		return FreshnessSignals{}, err
	}
	for connRows.Next() {
		var provider string
		var at *time.Time
		if err := connRows.Scan(&provider, &at); err != nil {
			connRows.Close()
			return FreshnessSignals{}, err
		}
		out.ForgeLastSync[provider] = at
	}
	if err := connRows.Err(); err != nil {
		connRows.Close()
		return FreshnessSignals{}, err
	}
	connRows.Close()

	if err := s.pool.QueryRow(ctx, `
		SELECT max(d.updated_at) FILTER (WHERE d.status='succeeded')
		FROM notification_deliveries d
		WHERE d.org_id=$1`, orgID).Scan(&out.NotificationLastSuccess); err != nil {
		return FreshnessSignals{}, err
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int FROM notification_destinations
		WHERE org_id=$1 AND enabled`, orgID).Scan(&out.NotificationDestinations); err != nil {
		return FreshnessSignals{}, err
	}

	if err := s.pool.QueryRow(ctx, `
		SELECT max(r.finished_at)
		FROM update_runs r
		JOIN update_requests req ON req.id = r.update_request_id
		WHERE req.org_id=$1 AND r.status='succeeded'`, orgID).Scan(&out.UpdateLastSuccess); err != nil {
		return FreshnessSignals{}, err
	}

	return out, nil
}
