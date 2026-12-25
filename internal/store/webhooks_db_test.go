//go:build dbtest

package store

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestWebhookDeliveryStoreIdempotencyAndState(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	otherOrgID := uuid.New()
	scope := uuid.NewString()
	deliveryID := "persist-" + uuid.NewString()[:8]

	first, err := st.PutWebhookDelivery(ctx, WebhookDelivery{
		OrgID: &orgID, Provider: "github", ScopeKey: scope, DeliveryID: deliveryID,
		Event: "push", Payload: json.RawMessage(`{"ref":"refs/heads/main"}`),
		SignatureOK: true, Status: "received",
	})
	if err != nil {
		t.Fatalf("PutWebhookDelivery: %v", err)
	}
	if first.ID == uuid.Nil || first.Status != "received" || first.ProcessedAt != nil {
		t.Fatalf("unexpected first delivery: %+v", first)
	}
	duplicate, err := st.PutWebhookDelivery(ctx, WebhookDelivery{
		OrgID: &orgID, Provider: "github", ScopeKey: scope, DeliveryID: deliveryID,
		Event: "push", Payload: json.RawMessage(`{"other":true}`),
		SignatureOK: true, Status: "ignored",
	})
	if err != nil {
		t.Fatalf("duplicate PutWebhookDelivery: %v", err)
	}
	if duplicate.ID != first.ID || duplicate.Status != "received" {
		t.Fatalf("duplicate altered delivery state: %+v vs %+v", duplicate, first)
	}
	var preserved map[string]any
	if err := json.Unmarshal(duplicate.Payload, &preserved); err != nil {
		t.Fatalf("decode preserved payload: %v", err)
	}
	if preserved["ref"] != "refs/heads/main" {
		t.Fatalf("duplicate overwrote payload: %s", duplicate.Payload)
	}

	enqueueID := "enqueue-" + uuid.NewString()[:8]
	recorded, job, enqueued, err := st.RecordWebhookDeliveryAndEnqueue(ctx, WebhookDelivery{
		OrgID: &orgID, Provider: "github", ScopeKey: scope, DeliveryID: enqueueID,
		Event: "push", Payload: json.RawMessage(`{"a":1}`), SignatureOK: true, Status: "received",
	}, "github.webhook.process", json.RawMessage(`{"event":"push"}`), 25)
	if err != nil || !enqueued || job == nil {
		t.Fatalf("RecordWebhookDeliveryAndEnqueue = (%+v, %+v, %v, %v)", recorded, job, enqueued, err)
	}
	if recorded.Status != "queued" || recorded.Detail != "processing job queued" {
		t.Fatalf("queued delivery state = %+v", recorded)
	}
	duplicateRecorded, duplicateJob, duplicateEnqueued, err := st.RecordWebhookDeliveryAndEnqueue(ctx, WebhookDelivery{
		OrgID: &orgID, Provider: "github", ScopeKey: scope, DeliveryID: enqueueID,
		Event: "push", Payload: json.RawMessage(`{"b":2}`), SignatureOK: true, Status: "received",
	}, "github.webhook.process", json.RawMessage(`{"event":"push"}`), 25)
	if err != nil || duplicateEnqueued || duplicateJob != nil {
		t.Fatalf("duplicate RecordWebhookDeliveryAndEnqueue = (%+v, %+v, %v, %v)", duplicateRecorded, duplicateJob, duplicateEnqueued, err)
	}
	if duplicateRecorded.ID != recorded.ID || !json.Valid(duplicateRecorded.Payload) {
		t.Fatalf("duplicate record mismatch: %+v", duplicateRecorded)
	}
	var jobCount int
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE org_id=$1 AND type='github.webhook.process' AND payload->>'event'='push'`, orgID).Scan(&jobCount); err != nil {
		t.Fatalf("count jobs: %v", err)
	}
	if jobCount != 1 {
		t.Fatalf("webhook jobs = %d, want 1", jobCount)
	}

	emptyDelivery, _, emptyEnqueued, err := st.RecordWebhookDeliveryAndEnqueue(ctx, WebhookDelivery{
		OrgID: &orgID, Provider: "github", ScopeKey: scope, DeliveryID: "empty-" + uuid.NewString()[:8],
		Event: "ping", SignatureOK: true, Status: "received",
	}, "", nil, 0)
	if err != nil || emptyEnqueued || string(emptyDelivery.Payload) != "{}" {
		t.Fatalf("empty payload default = %+v enqueued=%v err=%v", emptyDelivery, emptyEnqueued, err)
	}

	if err := st.UpdateWebhookDelivery(ctx, recorded.ID, "processed", "done"); err != nil {
		t.Fatalf("UpdateWebhookDelivery: %v", err)
	}
	loaded, err := st.WebhookDeliveryByID(ctx, orgID, recorded.ID)
	if err != nil {
		t.Fatalf("WebhookDeliveryByID: %v", err)
	}
	if loaded.Status != "processed" || loaded.Detail != "done" || loaded.ProcessedAt == nil {
		t.Fatalf("terminal delivery state = %+v", loaded)
	}
	if _, err := st.WebhookDeliveryByID(ctx, otherOrgID, recorded.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org WebhookDeliveryByID err = %v, want ErrNotFound", err)
	}

	summaries, total, err := st.WebhookDeliveriesFiltered(ctx, orgID, WebhookDeliveryFilter{
		Status: "processed", Provider: "github", Limit: 10,
	})
	if err != nil || total != 1 || len(summaries) != 1 {
		t.Fatalf("WebhookDeliveriesFiltered = (%d rows, total %d, err %v)", len(summaries), total, err)
	}
	if summaries[0].ID != recorded.ID || summaries[0].PayloadSize <= 0 {
		t.Fatalf("unexpected summary: %+v", summaries[0])
	}

	replayJob, err := st.EnqueueJob(ctx, orgID, nil, "github.webhook.process",
		json.RawMessage(`{"webhook_replay_key":"replay-unit"}`), 25)
	if err != nil {
		t.Fatalf("EnqueueJob replay: %v", err)
	}
	found, err := st.JobByReplayKey(ctx, orgID, "replay-unit")
	if err != nil || found.ID != replayJob.ID {
		t.Fatalf("JobByReplayKey = (%+v, %v), want %s", found, err, replayJob.ID)
	}
	if _, err := st.JobByReplayKey(ctx, orgID, "missing-replay-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing replay key err = %v, want ErrNotFound", err)
	}
	_ = duplicate
}
