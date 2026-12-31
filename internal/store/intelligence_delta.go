package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// IntelligenceDeltaResult describes the item-level changes produced by one
// source synchronization. It drives typed delta events and incremental match
// re-evaluation scoped to affected projects.
type IntelligenceDeltaResult struct {
	Added              []string    `json:"added"`
	Changed            []string    `json:"changed"`
	Removed            []string    `json:"removed"`
	KEVChanged         []string    `json:"kev_changed"`
	EPSSChanged        []string    `json:"epss_changed"`
	AffectedProjectIDs []uuid.UUID `json:"affected_project_ids"`
	ChangeCount        int         `json:"change_count"`
}

func (r IntelligenceDeltaResult) HasChanges() bool {
	return len(r.Added)+len(r.Changed)+len(r.Removed) > 0
}

// ReplaceIntelligenceItemsDelta reconciles one source mirror from a slice.
func (s *Store) ReplaceIntelligenceItemsDelta(ctx context.Context, orgID, sourceID uuid.UUID, items []IntelligenceItemInput) (IntelligenceDeltaResult, int, error) {
	return s.ReplaceIntelligenceItemsDeltaStream(ctx, orgID, sourceID, &sliceIntelligenceItemIterator{items: items})
}

// ReplaceIntelligenceItemsDeltaStream atomically reconciles one source mirror
// by staging the new rows, then applying only added/changed/removed items.
// Unchanged item rows keep their ids and matches. It returns the typed delta
// and affected project ids computed from old/new identifiers and aliases.
func (s *Store) ReplaceIntelligenceItemsDeltaStream(ctx context.Context, orgID, sourceID uuid.UUID, it IntelligenceItemIterator) (IntelligenceDeltaResult, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('parcelot:intel:' || $1::text)::bigint)`, orgID); err != nil {
		return IntelligenceDeltaResult{}, 0, fmt.Errorf("lock org intelligence state: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE intelligence_items_stage (LIKE intelligence_items INCLUDING DEFAULTS) ON COMMIT DROP`); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	src := &intelligenceItemCopySource{it: it, orgID: orgID, srcID: sourceID}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"intelligence_items_stage"}, intelligenceItemColumns, src); err != nil {
		return IntelligenceDeltaResult{}, 0, fmt.Errorf("stage intelligence mirror rows: %w", err)
	}
	res := IntelligenceDeltaResult{
		Added: []string{}, Changed: []string{}, Removed: []string{},
		KEVChanged: []string{}, EPSSChanged: []string{}, AffectedProjectIDs: []uuid.UUID{},
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE intelligence_delta_ids (identifier text NOT NULL) ON COMMIT DROP`); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	// Removed items: old rows not present in the staged set.
	removedSQL := `
		SELECT i.external_id FROM intelligence_items i
		WHERE i.org_id=$1 AND i.source_id=$2 AND NOT EXISTS (
			SELECT 1 FROM intelligence_items_stage st
			WHERE st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id
		) ORDER BY i.external_id`
	rows, err := tx.Query(ctx, removedSQL, orgID, sourceID)
	if err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return IntelligenceDeltaResult{}, 0, err
		}
		res.Removed = append(res.Removed, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return IntelligenceDeltaResult{}, 0, err
	}
	rows.Close()

	changedSQL := `
		SELECT i.external_id,
			(i.kev_exploited IS DISTINCT FROM st.kev_exploited),
			(i.epss_score IS DISTINCT FROM st.epss_score OR i.epss_percentile IS DISTINCT FROM st.epss_percentile)
		FROM intelligence_items i
		JOIN intelligence_items_stage st ON st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id
		WHERE i.org_id=$1 AND i.source_id=$2 AND (
			i.raw_sha256 IS DISTINCT FROM st.raw_sha256 OR i.aliases IS DISTINCT FROM st.aliases OR
			i.cwes IS DISTINCT FROM st.cwes OR i.kev_exploited IS DISTINCT FROM st.kev_exploited OR
			i.epss_score IS DISTINCT FROM st.epss_score OR i.epss_percentile IS DISTINCT FROM st.epss_percentile
		)
		ORDER BY i.external_id`
	rows, err = tx.Query(ctx, changedSQL, orgID, sourceID)
	if err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	for rows.Next() {
		var id string
		var kevChanged, epssChanged bool
		if err := rows.Scan(&id, &kevChanged, &epssChanged); err != nil {
			rows.Close()
			return IntelligenceDeltaResult{}, 0, err
		}
		res.Changed = append(res.Changed, id)
		if kevChanged {
			res.KEVChanged = append(res.KEVChanged, id)
		}
		if epssChanged {
			res.EPSSChanged = append(res.EPSSChanged, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return IntelligenceDeltaResult{}, 0, err
	}
	rows.Close()

	addedSQL := `
		SELECT st.external_id FROM intelligence_items_stage st
		WHERE st.org_id=$1 AND st.source_id=$2 AND NOT EXISTS (
			SELECT 1 FROM intelligence_items i
			WHERE i.org_id=st.org_id AND i.source_id=st.source_id AND i.external_id=st.external_id
		) ORDER BY st.external_id`
	rows, err = tx.Query(ctx, addedSQL, orgID, sourceID)
	if err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return IntelligenceDeltaResult{}, 0, err
		}
		res.Added = append(res.Added, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return IntelligenceDeltaResult{}, 0, err
	}
	rows.Close()

	// Affected identifiers: old/new external ids and aliases of added, changed and removed rows.
	identSQL := `
		INSERT INTO intelligence_delta_ids (identifier)
		SELECT i.external_id FROM intelligence_items i
		WHERE i.org_id=$1 AND i.source_id=$2 AND NOT EXISTS (
			SELECT 1 FROM intelligence_items_stage st WHERE st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id)
		UNION
		SELECT i.external_id FROM intelligence_items i
		JOIN intelligence_items_stage st ON st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id
		WHERE i.org_id=$1 AND i.source_id=$2 AND (
			i.raw_sha256 IS DISTINCT FROM st.raw_sha256 OR i.aliases IS DISTINCT FROM st.aliases OR i.cwes IS DISTINCT FROM st.cwes
			OR i.kev_exploited IS DISTINCT FROM st.kev_exploited OR i.epss_score IS DISTINCT FROM st.epss_score OR i.epss_percentile IS DISTINCT FROM st.epss_percentile)
		UNION
		SELECT unnest(i.aliases) FROM intelligence_items i
		WHERE i.org_id=$1 AND i.source_id=$2 AND (
			NOT EXISTS (SELECT 1 FROM intelligence_items_stage st WHERE st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id)
			OR EXISTS (SELECT 1 FROM intelligence_items_stage st WHERE st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id
				AND (i.raw_sha256 IS DISTINCT FROM st.raw_sha256 OR i.aliases IS DISTINCT FROM st.aliases OR i.cwes IS DISTINCT FROM st.cwes
					OR i.kev_exploited IS DISTINCT FROM st.kev_exploited OR i.epss_score IS DISTINCT FROM st.epss_score OR i.epss_percentile IS DISTINCT FROM st.epss_percentile)))
		UNION
		SELECT st.external_id FROM intelligence_items_stage st
		WHERE st.org_id=$1 AND st.source_id=$2 AND NOT EXISTS (
			SELECT 1 FROM intelligence_items i WHERE i.org_id=st.org_id AND i.source_id=st.source_id AND i.external_id=st.external_id)
		UNION
		SELECT st.external_id FROM intelligence_items_stage st
		JOIN intelligence_items i ON i.org_id=st.org_id AND i.source_id=st.source_id AND i.external_id=st.external_id
		WHERE st.org_id=$1 AND st.source_id=$2 AND (
			i.raw_sha256 IS DISTINCT FROM st.raw_sha256 OR i.aliases IS DISTINCT FROM st.aliases OR i.cwes IS DISTINCT FROM st.cwes
			OR i.kev_exploited IS DISTINCT FROM st.kev_exploited OR i.epss_score IS DISTINCT FROM st.epss_score OR i.epss_percentile IS DISTINCT FROM st.epss_percentile)
		UNION
		SELECT unnest(st.aliases) FROM intelligence_items_stage st
		WHERE st.org_id=$1 AND st.source_id=$2 AND (
			NOT EXISTS (SELECT 1 FROM intelligence_items i WHERE i.org_id=st.org_id AND i.source_id=st.source_id AND i.external_id=st.external_id)
			OR EXISTS (SELECT 1 FROM intelligence_items i WHERE i.org_id=st.org_id AND i.source_id=st.source_id AND i.external_id=st.external_id
				AND (i.raw_sha256 IS DISTINCT FROM st.raw_sha256 OR i.aliases IS DISTINCT FROM st.aliases OR i.cwes IS DISTINCT FROM st.cwes
					OR i.kev_exploited IS DISTINCT FROM st.kev_exploited OR i.epss_score IS DISTINCT FROM st.epss_score OR i.epss_percentile IS DISTINCT FROM st.epss_percentile)))`
	if _, err := tx.Exec(ctx, identSQL, orgID, sourceID); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}

	updateSQL := `
		UPDATE intelligence_items i SET
			aliases=st.aliases, cwes=st.cwes, epss_score=st.epss_score, epss_percentile=st.epss_percentile,
			kev_exploited=st.kev_exploited, vendor_project=st.vendor_project, product=st.product,
			vulnerability_name=st.vulnerability_name, required_action=st.required_action, notes=st.notes,
			evidence_url=st.evidence_url, reference_urls=st.reference_urls, date_added=st.date_added,
			due_date=st.due_date, raw=st.raw, raw_sha256=st.raw_sha256, upstream_modified_at=st.upstream_modified_at,
			updated_at=now()
		FROM intelligence_items_stage st
		WHERE i.org_id=$1 AND i.source_id=$2 AND st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id
			AND (i.raw_sha256 IS DISTINCT FROM st.raw_sha256 OR i.aliases IS DISTINCT FROM st.aliases OR i.cwes IS DISTINCT FROM st.cwes
				OR i.kev_exploited IS DISTINCT FROM st.kev_exploited OR i.epss_score IS DISTINCT FROM st.epss_score
				OR i.epss_percentile IS DISTINCT FROM st.epss_percentile)`
	if _, err := tx.Exec(ctx, updateSQL, orgID, sourceID); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	insertSQL := `INSERT INTO intelligence_items (` + strings.Join(intelligenceItemColumns, ", ") + `)
		SELECT ` + strings.Join(intelligenceItemColumns, ", ") + ` FROM intelligence_items_stage st
		WHERE st.org_id=$1 AND st.source_id=$2 AND NOT EXISTS (
			SELECT 1 FROM intelligence_items i WHERE i.org_id=st.org_id AND i.source_id=st.source_id AND i.external_id=st.external_id)`
	if _, err := tx.Exec(ctx, insertSQL, orgID, sourceID); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM intelligence_items i WHERE i.org_id=$1 AND i.source_id=$2 AND NOT EXISTS (
		SELECT 1 FROM intelligence_items_stage st WHERE st.org_id=i.org_id AND st.source_id=i.source_id AND st.external_id=i.external_id)`, orgID, sourceID); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	affectedRows, err := tx.Query(ctx, `
		SELECT DISTINCT e.project_id
		FROM scan_findings f
		JOIN scan_evidence e ON e.scan_run_id=f.scan_run_id
		WHERE f.org_id=$1 AND (
			f.vulnerability_id IN (SELECT identifier FROM intelligence_delta_ids)
			OR f.aliases && ARRAY(SELECT identifier FROM intelligence_delta_ids)
		)
		ORDER BY e.project_id`, orgID)
	if err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	for affectedRows.Next() {
		var projectID uuid.UUID
		if err := affectedRows.Scan(&projectID); err != nil {
			affectedRows.Close()
			return IntelligenceDeltaResult{}, 0, err
		}
		res.AffectedProjectIDs = append(res.AffectedProjectIDs, projectID)
	}
	if err := affectedRows.Err(); err != nil {
		affectedRows.Close()
		return IntelligenceDeltaResult{}, 0, err
	}
	affectedRows.Close()
	if err := tx.Commit(ctx); err != nil {
		return IntelligenceDeltaResult{}, 0, err
	}
	res.ChangeCount = len(res.Added) + len(res.Changed) + len(res.Removed)
	return res, src.count, nil
}

// RebuildIntelligenceMatchesForSourceProjects recomputes source matches only
// for the affected projects. Unrelated projects keep their existing match rows.
func (s *Store) RebuildIntelligenceMatchesForSourceProjects(ctx context.Context, orgID, sourceID uuid.UUID, projectIDs []uuid.UUID) error {
	if len(projectIDs) == 0 {
		return nil
	}
	if sourceID == uuid.Nil {
		return fmt.Errorf("source id is required for scoped intelligence rebuild")
	}
	deleteSQL := `DELETE FROM intelligence_matches
		WHERE org_id=$1 AND project_id = ANY($3::uuid[])
			AND intelligence_item_id IN (SELECT id FROM intelligence_items WHERE org_id=$1 AND source_id=$2)`
	insertSQL := intelligenceMatchInsertSQL(` AND e.project_id = ANY($3::uuid[])`, ` AND i.source_id=$2`, ` AND i.source_id=$2`)
	return s.rebuildIntelligenceMatchesLocked(ctx, orgID, deleteSQL, []any{orgID, sourceID, projectIDs}, insertSQL, []any{orgID, sourceID, projectIDs})
}

// SourceMatchCounts returns current match counts per project for one source.
func (s *Store) SourceMatchCounts(ctx context.Context, orgID, sourceID uuid.UUID, projectIDs []uuid.UUID) (map[uuid.UUID]int, error) {
	out := map[uuid.UUID]int{}
	if len(projectIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT m.project_id, count(*)::int
		FROM intelligence_matches m
		JOIN intelligence_items i ON i.id=m.intelligence_item_id
		WHERE m.org_id=$1 AND i.source_id=$2 AND m.project_id = ANY($3::uuid[])
		GROUP BY m.project_id`, orgID, sourceID, projectIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var projectID uuid.UUID
		var count int
		if err := rows.Scan(&projectID, &count); err != nil {
			return nil, err
		}
		out[projectID] = count
	}
	return out, rows.Err()
}

// IntelligenceDeltaEvent is one typed intelligence change event.
type IntelligenceDeltaEvent struct {
	ID         uuid.UUID       `json:"id"`
	OrgID      uuid.UUID       `json:"org_id"`
	SourceID   *uuid.UUID      `json:"source_id,omitempty"`
	SourceKey  string          `json:"source_key"`
	EventType  string          `json:"event_type"`
	SubjectKey string          `json:"subject_key"`
	ProjectID  *uuid.UUID      `json:"project_id,omitempty"`
	ExternalID string          `json:"external_id,omitempty"`
	Payload    json.RawMessage `json:"payload"`
	OccurredAt time.Time       `json:"occurred_at"`
	CreatedAt  time.Time       `json:"created_at"`
}

// IntelligenceDeltaRun records one delta evaluation (applied/debounced/failed).
type IntelligenceDeltaRun struct {
	ID               uuid.UUID       `json:"id"`
	OrgID            uuid.UUID       `json:"org_id"`
	SourceID         *uuid.UUID      `json:"source_id,omitempty"`
	SourceKey        string          `json:"source_key"`
	Result           string          `json:"result"`
	ChangedItems     int             `json:"changed_items"`
	AffectedProjects int             `json:"affected_projects"`
	EventsEmitted    int             `json:"events_emitted"`
	DurationMS       int             `json:"duration_ms"`
	Detail           json.RawMessage `json:"detail"`
	CreatedAt        time.Time       `json:"created_at"`
}

// IntelligenceDeltaEventInput is one event to persist.
type IntelligenceDeltaEventInput struct {
	SourceKey  string
	EventType  string
	SubjectKey string
	ProjectID  *uuid.UUID
	ExternalID string
	Payload    map[string]any
	OccurredAt time.Time
}

// RecordIntelligenceDeltaRun persists one delta run.
func (s *Store) RecordIntelligenceDeltaRun(ctx context.Context, run IntelligenceDeltaRun) error {
	detail := run.Detail
	if len(detail) == 0 {
		detail = json.RawMessage(`{}`)
	}
	return s.pool.QueryRow(ctx, `
		INSERT INTO intelligence_delta_runs (org_id, source_id, source_key, result, changed_items, affected_projects, events_emitted, duration_ms, detail)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id, created_at`,
		run.OrgID, run.SourceID, run.SourceKey, run.Result, run.ChangedItems, run.AffectedProjects, run.EventsEmitted, run.DurationMS, string(detail),
	).Scan(&run.ID, &run.CreatedAt)
}

// InsertIntelligenceDeltaEvents persists typed change events in one statement.
func (s *Store) InsertIntelligenceDeltaEvents(ctx context.Context, orgID, sourceID uuid.UUID, sourceKey string, events []IntelligenceDeltaEventInput) error {
	if len(events) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, ev := range events {
		payload := ev.Payload
		if payload == nil {
			payload = map[string]any{}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		occurred := ev.OccurredAt
		if occurred.IsZero() {
			occurred = time.Now().UTC()
		}
		batch.Queue(`
			INSERT INTO intelligence_delta_events (org_id, source_id, source_key, event_type, subject_key, project_id, external_id, payload, occurred_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			orgID, sourceID, sourceKey, ev.EventType, ev.SubjectKey, ev.ProjectID, ev.ExternalID, raw, occurred)
	}
	results := s.pool.SendBatch(ctx, batch)
	defer func() { _ = results.Close() }()
	for range events {
		if _, err := results.Exec(); err != nil {
			return err
		}
	}
	return nil
}

// IntelligenceDeltaEventFilter bounds delta event reads.
type IntelligenceDeltaEventFilter struct {
	SourceKey  string
	EventType  string
	ProjectID  *uuid.UUID
	ExternalID string
	Limit      int
	Offset     int
}

// IntelligenceDeltaEvents returns bounded org-scoped delta events newest first.
func (s *Store) IntelligenceDeltaEvents(ctx context.Context, orgID uuid.UUID, filter IntelligenceDeltaEventFilter) ([]IntelligenceDeltaEvent, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	conds := []string{"org_id=$1"}
	args := []any{orgID}
	if key := strings.TrimSpace(filter.SourceKey); key != "" {
		args = append(args, key)
		conds = append(conds, fmt.Sprintf("source_key=$%d", len(args)))
	}
	if typ := strings.TrimSpace(filter.EventType); typ != "" {
		args = append(args, typ)
		conds = append(conds, fmt.Sprintf("event_type=$%d", len(args)))
	}
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		conds = append(conds, fmt.Sprintf("project_id=$%d", len(args)))
	}
	if ext := strings.TrimSpace(filter.ExternalID); ext != "" {
		args = append(args, ext)
		conds = append(conds, fmt.Sprintf("external_id=$%d", len(args)))
	}
	where := strings.Join(conds, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM intelligence_delta_events WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT id, org_id, source_id, source_key, event_type, subject_key, project_id, external_id, payload, occurred_at, created_at
		FROM intelligence_delta_events WHERE `+where+`
		ORDER BY occurred_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(pageArgs)-1, len(pageArgs)), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []IntelligenceDeltaEvent{}
	for rows.Next() {
		var ev IntelligenceDeltaEvent
		if err := rows.Scan(&ev.ID, &ev.OrgID, &ev.SourceID, &ev.SourceKey, &ev.EventType, &ev.SubjectKey,
			&ev.ProjectID, &ev.ExternalID, &ev.Payload, &ev.OccurredAt, &ev.CreatedAt); err != nil {
			return nil, 0, err
		}
		if len(ev.Payload) == 0 {
			ev.Payload = json.RawMessage(`{}`)
		}
		out = append(out, ev)
	}
	return out, total, rows.Err()
}

// IntelligenceDeltaRuns returns recent delta runs newest first.
func (s *Store) IntelligenceDeltaRuns(ctx context.Context, orgID uuid.UUID, limit int) ([]IntelligenceDeltaRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, org_id, source_id, source_key, result, changed_items, affected_projects, events_emitted, duration_ms, detail, created_at
		FROM intelligence_delta_runs WHERE org_id=$1
		ORDER BY created_at DESC, id DESC LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelligenceDeltaRun{}
	for rows.Next() {
		var run IntelligenceDeltaRun
		if err := rows.Scan(&run.ID, &run.OrgID, &run.SourceID, &run.SourceKey, &run.Result, &run.ChangedItems,
			&run.AffectedProjects, &run.EventsEmitted, &run.DurationMS, &run.Detail, &run.CreatedAt); err != nil {
			return nil, err
		}
		if len(run.Detail) == 0 {
			run.Detail = json.RawMessage(`{}`)
		}
		out = append(out, run)
	}
	return out, rows.Err()
}
