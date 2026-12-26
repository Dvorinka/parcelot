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
)

// WebhookDelivery is one verified or rejected provider delivery.
type WebhookDelivery struct {
	ID          uuid.UUID       `json:"id"`
	OrgID       *uuid.UUID      `json:"org_id"`
	Provider    string          `json:"provider"`
	ScopeKey    string          `json:"scope_key"`
	DeliveryID  string          `json:"delivery_id"`
	Event       string          `json:"event"`
	Payload     json.RawMessage `json:"payload"`
	SignatureOK bool            `json:"signature_ok"`
	Status      string          `json:"status"`
	Detail      string          `json:"detail"`
	ReceivedAt  time.Time       `json:"received_at"`
	ProcessedAt *time.Time      `json:"processed_at"`
}

// WebhookDeliverySummary is the concise list shape: no raw payload.
type WebhookDeliverySummary struct {
	ID          uuid.UUID  `json:"id"`
	OrgID       *uuid.UUID `json:"org_id"`
	Provider    string     `json:"provider"`
	ScopeKey    string     `json:"scope_key"`
	DeliveryID  string     `json:"delivery_id"`
	Event       string     `json:"event"`
	SignatureOK bool       `json:"signature_ok"`
	Status      string     `json:"status"`
	Detail      string     `json:"detail"`
	ReceivedAt  time.Time  `json:"received_at"`
	ProcessedAt *time.Time `json:"processed_at"`
	PayloadSize int        `json:"payload_size"`
}

const webhookDeliveryColumns = `id, org_id, provider, scope_key, delivery_id, event,
	payload, signature_ok, status, detail, received_at, processed_at`

const webhookDeliverySummaryColumns = `id, org_id, provider, scope_key, delivery_id, event,
	signature_ok, status, detail, received_at, processed_at, octet_length(payload::text)`

func scanWebhookDelivery(row interface{ Scan(...any) error }) (WebhookDelivery, error) {
	delivery := WebhookDelivery{}
	err := row.Scan(
		&delivery.ID, &delivery.OrgID, &delivery.Provider, &delivery.ScopeKey,
		&delivery.DeliveryID, &delivery.Event, &delivery.Payload,
		&delivery.SignatureOK, &delivery.Status, &delivery.Detail,
		&delivery.ReceivedAt, &delivery.ProcessedAt,
	)
	if err != nil {
		return WebhookDelivery{}, err
	}
	return delivery, nil
}

// WebhookScopeKey derives the dedupe scope for a delivery when the caller did
// not pin one (org-scoped deliveries dedupe per org; unscoped per provider).
func WebhookScopeKey(delivery WebhookDelivery) string {
	if scope := strings.TrimSpace(delivery.ScopeKey); scope != "" {
		return scope
	}
	if delivery.OrgID != nil {
		return delivery.OrgID.String()
	}
	return ""
}

// PutWebhookDelivery stores a delivery idempotently within its scope.
func (s *Store) PutWebhookDelivery(ctx context.Context, delivery WebhookDelivery) (WebhookDelivery, error) {
	if delivery.ID == uuid.Nil {
		delivery.ID = uuid.New()
	}
	if len(delivery.Payload) == 0 {
		delivery.Payload = json.RawMessage(`{}`)
	}
	scope := WebhookScopeKey(delivery)
	stored, err := scanWebhookDelivery(s.pool.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (
			id, org_id, provider, scope_key, delivery_id, event, payload,
			signature_ok, status, detail
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (provider, scope_key, delivery_id) DO UPDATE
			SET payload = webhook_deliveries.payload
		RETURNING `+webhookDeliveryColumns,
		delivery.ID, delivery.OrgID, delivery.Provider, scope, delivery.DeliveryID,
		delivery.Event, string(delivery.Payload), delivery.SignatureOK,
		delivery.Status, delivery.Detail,
	))
	if err != nil {
		return WebhookDelivery{}, err
	}
	return stored, nil
}

// RecordWebhookDeliveryAndEnqueue inserts the delivery and, only for the
// caller that wins the insert, enqueues exactly one processing job in the
// same transaction. Duplicate concurrent deliveries enqueue nothing.
// jobType "" (and nil jobPayload) records the delivery without a job.
func (s *Store) RecordWebhookDeliveryAndEnqueue(ctx context.Context, delivery WebhookDelivery, jobType string, jobPayload json.RawMessage, priority int) (WebhookDelivery, *Job, bool, error) {
	if delivery.ID == uuid.Nil {
		delivery.ID = uuid.New()
	}
	if len(delivery.Payload) == 0 {
		delivery.Payload = json.RawMessage(`{}`)
	}
	if priority == 0 {
		priority = 25
	}
	scope := WebhookScopeKey(delivery)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return WebhookDelivery{}, nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	stored, err := scanWebhookDelivery(tx.QueryRow(ctx, `
		INSERT INTO webhook_deliveries (
			id, org_id, provider, scope_key, delivery_id, event, payload,
			signature_ok, status, detail
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (provider, scope_key, delivery_id) DO NOTHING
		RETURNING `+webhookDeliveryColumns,
		delivery.ID, delivery.OrgID, delivery.Provider, scope, delivery.DeliveryID,
		delivery.Event, string(delivery.Payload), delivery.SignatureOK,
		delivery.Status, delivery.Detail,
	))
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return WebhookDelivery{}, nil, false, err
		}
		existing, lookupErr := scanWebhookDelivery(tx.QueryRow(ctx, `
			SELECT `+webhookDeliveryColumns+`
			FROM webhook_deliveries
			WHERE provider = $1 AND scope_key = $2 AND delivery_id = $3`,
			delivery.Provider, scope, delivery.DeliveryID))
		if lookupErr != nil {
			return WebhookDelivery{}, nil, false, lookupErr
		}
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return WebhookDelivery{}, nil, false, commitErr
		}
		return existing, nil, false, nil
	}

	var queuedJob *Job
	if jobType != "" && len(jobPayload) > 0 && delivery.OrgID != nil {
		created, enqueueErr := scanJob(tx.QueryRow(ctx, `
			INSERT INTO jobs (org_id, project_id, type, payload, priority)
			VALUES ($1,NULL,$2,$3,$4)
			RETURNING `+jobCols,
			*delivery.OrgID, jobType, string(jobPayload), priority))
		if enqueueErr != nil {
			return WebhookDelivery{}, nil, false, enqueueErr
		}
		queuedJob = &created
		if _, updateErr := tx.Exec(ctx,
			`UPDATE webhook_deliveries SET status='queued', detail='processing job queued' WHERE id=$1`,
			stored.ID); updateErr != nil {
			return WebhookDelivery{}, nil, false, updateErr
		}
		stored.Status = "queued"
		stored.Detail = "processing job queued"
	}
	if err := tx.Commit(ctx); err != nil {
		return WebhookDelivery{}, nil, false, err
	}
	return stored, queuedJob, queuedJob != nil, nil
}

// UpdateWebhookDelivery sets terminal processing state.
func (s *Store) UpdateWebhookDelivery(ctx context.Context, id uuid.UUID, status, detail string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE webhook_deliveries
		SET status = $2, detail = $3, processed_at = now()
		WHERE id = $1`, id, status, detail)
	return err
}

// WebhookDeliveryByID loads one org-scoped delivery including its payload.
func (s *Store) WebhookDeliveryByID(ctx context.Context, orgID, id uuid.UUID) (WebhookDelivery, error) {
	delivery, err := scanWebhookDelivery(s.pool.QueryRow(ctx, `
		SELECT `+webhookDeliveryColumns+`
		FROM webhook_deliveries
		WHERE org_id = $1 AND id = $2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return WebhookDelivery{}, ErrNotFound
	}
	return delivery, err
}

// WebhookDeliveryFilter configures the delivery list query.
type WebhookDeliveryFilter struct {
	Status   string
	Provider string
	Limit    int
	Offset   int
}

// WebhookDeliveriesFiltered lists org deliveries as payload-free summaries.
func (s *Store) WebhookDeliveriesFiltered(ctx context.Context, orgID uuid.UUID, filter WebhookDeliveryFilter) ([]WebhookDeliverySummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	args := []any{orgID}
	conditions := []string{"org_id = $1"}
	if status := strings.TrimSpace(filter.Status); status != "" {
		args = append(args, status)
		conditions = append(conditions, fmt.Sprintf("status = $%d", len(args)))
	}
	if provider := strings.TrimSpace(filter.Provider); provider != "" {
		args = append(args, provider)
		conditions = append(conditions, fmt.Sprintf("provider = $%d", len(args)))
	}
	where := strings.Join(conditions, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM webhook_deliveries WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	queryArgs := append(append([]any{}, args...), limit, offset)
	limitPlaceholder := len(queryArgs) - 1
	offsetPlaceholder := len(queryArgs)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT %s
		FROM webhook_deliveries
		WHERE %s
		ORDER BY received_at DESC, id DESC
		LIMIT $%d OFFSET $%d`, webhookDeliverySummaryColumns, where, limitPlaceholder, offsetPlaceholder), queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	summaries := []WebhookDeliverySummary{}
	for rows.Next() {
		var summary WebhookDeliverySummary
		if err := rows.Scan(
			&summary.ID, &summary.OrgID, &summary.Provider, &summary.ScopeKey,
			&summary.DeliveryID, &summary.Event, &summary.SignatureOK,
			&summary.Status, &summary.Detail, &summary.ReceivedAt,
			&summary.ProcessedAt, &summary.PayloadSize,
		); err != nil {
			return nil, 0, err
		}
		summaries = append(summaries, summary)
	}
	return summaries, total, rows.Err()
}

// WebhookDeliveries lists recent org deliveries (summaries without payloads).
func (s *Store) WebhookDeliveries(ctx context.Context, orgID uuid.UUID, limit int) ([]WebhookDelivery, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+webhookDeliveryColumns+`
		FROM webhook_deliveries
		WHERE org_id = $1
		ORDER BY received_at DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	deliveries := []WebhookDelivery{}
	for rows.Next() {
		delivery, scanErr := scanWebhookDelivery(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		deliveries = append(deliveries, delivery)
	}
	return deliveries, rows.Err()
}

// JobByReplayKey returns an already-enqueued replay job for an idempotency key.
func (s *Store) JobByReplayKey(ctx context.Context, orgID uuid.UUID, replayKey string) (Job, error) {
	job, err := scanJob(s.pool.QueryRow(ctx, `
		SELECT `+jobCols+`
		FROM jobs
		WHERE org_id = $1 AND payload->>'webhook_replay_key' = $2
		ORDER BY created_at DESC
		LIMIT 1`, orgID, replayKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	return job, err
}

// PruneWebhookDeliveries deletes terminal webhook deliveries older than their
// status cutoffs in bounded batches.
func (s *Store) PruneWebhookDeliveries(ctx context.Context, orgID *uuid.UUID, ignoredCutoff, processedCutoff time.Time, batchLimit int) (int64, error) {
	return pruneInBatches(batchLimit, func(limit int) (int64, error) {
		result, err := s.pool.Exec(ctx, `
			DELETE FROM webhook_deliveries
			WHERE ctid IN (
				SELECT ctid FROM webhook_deliveries
				WHERE ($1::uuid IS NULL OR org_id = $1::uuid)
					AND (
						(status = 'ignored' AND COALESCE(processed_at, received_at) < $2::timestamptz)
						OR (status IN ('processed','failed') AND COALESCE(processed_at, received_at) < $3::timestamptz)
					)
				LIMIT $4
			)`, orgID, ignoredCutoff.UTC(), processedCutoff.UTC(), limit)
		if err != nil {
			return 0, err
		}
		return result.RowsAffected(), nil
	})
}
