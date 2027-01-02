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

// StagedCampaignDetail extends a portfolio campaign with rollout stage,
// verification state, linked mitigation-until-patch rules, and timeline events.
type StagedCampaignDetail struct {
	PortfolioUpdateCampaign
	CanaryProjectIDs        []uuid.UUID        `json:"canary_project_ids"`
	VerificationStatus      string             `json:"verification_status"`
	VerificationEvidence    json.RawMessage    `json:"verification_evidence"`
	PausedReason            string             `json:"paused_reason"`
	LinkedMitigationRuleIDs []uuid.UUID        `json:"linked_mitigation_rule_ids"`
	AutoMergeEnabled        bool               `json:"auto_merge_enabled"`
	Events                  []RemediationEvent `json:"events"`
}

// RemediationEvent is one ordered timeline entry for a staged campaign.
type RemediationEvent struct {
	ID         uuid.UUID       `json:"id"`
	CampaignID uuid.UUID       `json:"campaign_id"`
	Stage      string          `json:"stage"`
	EventType  string          `json:"event_type"`
	ActorID    *uuid.UUID      `json:"actor_id,omitempty"`
	Summary    string          `json:"summary"`
	Metadata   json.RawMessage `json:"metadata"`
	CreatedAt  time.Time       `json:"created_at"`
}

// RemediationEffectivenessReport computes event-backed remediation metrics from
// real database rows with zero synthetic estimates.
type RemediationEffectivenessReport struct {
	TotalCampaigns        int      `json:"total_campaigns"`
	CompletedCampaigns    int      `json:"completed_campaigns"`
	PausedCampaigns       int      `json:"paused_campaigns"`
	RolledBackCampaigns   int      `json:"rolled_back_campaigns"`
	TotalUpdateRequests   int      `json:"total_update_requests"`
	PROpenedRequests      int      `json:"pr_opened_requests"`
	FailedUpdateRequests  int      `json:"failed_update_requests"`
	FixAcceptanceRate     *float64 `json:"fix_acceptance_rate"`
	MeanTimeToPatchHours  *float64 `json:"mean_time_to_patch_hours"`
	FalsePositiveFeedback int      `json:"false_positive_feedback"`
	NotAffectedFeedback   int      `json:"not_affected_feedback"`
	MitigationsRetired    int      `json:"mitigations_retired"`
	DataNote              string   `json:"data_note"`
}

func (s *Store) GetStagedCampaign(ctx context.Context, orgID, id uuid.UUID) (StagedCampaignDetail, error) {
	var d StagedCampaignDetail
	var rawEv []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id, org_id, name, grouping, incremental, max_projects, engine_version,
			policy, total_projects, queued_count, skipped_unchanged_count, skipped_active_count,
			skipped_ineligible_count, created_by, created_at,
			rollout_stage, canary_project_ids, verification_status, verification_evidence,
			paused_reason, linked_mitigation_rule_ids, auto_merge_enabled
		FROM portfolio_update_campaigns
		WHERE org_id = $1 AND id = $2`, orgID, id).Scan(
		&d.ID, &d.OrgID, &d.Name, &d.Grouping, &d.Incremental, &d.MaxProjects, &d.EngineVersion,
		&d.Policy, &d.TotalProjects, &d.QueuedCount, &d.SkippedUnchangedCount, &d.SkippedActiveCount,
		&d.SkippedIneligibleCount, &d.CreatedBy, &d.CreatedAt,
		&d.RolloutStage, &d.CanaryProjectIDs, &d.VerificationStatus, &rawEv,
		&d.PausedReason, &d.LinkedMitigationRuleIDs, &d.AutoMergeEnabled,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return StagedCampaignDetail{}, ErrNotFound
	}
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	if d.CanaryProjectIDs == nil {
		d.CanaryProjectIDs = []uuid.UUID{}
	}
	if d.LinkedMitigationRuleIDs == nil {
		d.LinkedMitigationRuleIDs = []uuid.UUID{}
	}
	if len(rawEv) == 0 {
		d.VerificationEvidence = json.RawMessage(`{}`)
	} else {
		d.VerificationEvidence = rawEv
	}
	events, err := s.listCampaignEvents(ctx, orgID, id)
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	d.Events = events
	return d, nil
}

func (s *Store) listCampaignEvents(ctx context.Context, orgID, campaignID uuid.UUID) ([]RemediationEvent, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, campaign_id, stage, event_type, actor_id, summary, metadata, created_at
		FROM remediation_campaign_events
		WHERE org_id = $1 AND campaign_id = $2
		ORDER BY created_at DESC, id DESC
		LIMIT 100`, orgID, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RemediationEvent{}
	for rows.Next() {
		var e RemediationEvent
		var meta []byte
		if err := rows.Scan(&e.ID, &e.CampaignID, &e.Stage, &e.EventType, &e.ActorID, &e.Summary, &meta, &e.CreatedAt); err != nil {
			return nil, err
		}
		if len(meta) == 0 {
			e.Metadata = json.RawMessage(`{}`)
		} else {
			e.Metadata = meta
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func appendCampaignEvent(ctx context.Context, tx pgx.Tx, orgID, campaignID uuid.UUID, actorID *uuid.UUID, stage, eventType, summary string, meta map[string]any) error {
	raw, _ := json.Marshal(meta)
	if len(raw) == 0 {
		raw = []byte(`{}`)
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO remediation_campaign_events (org_id, campaign_id, stage, event_type, actor_id, summary, metadata)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
		orgID, campaignID, stage, eventType, actorID, summary, string(raw))
	return err
}

// AdvanceStagedCampaign moves planned -> canary -> verifying -> rolling_out -> completed.
// It refuses to advance past a failed verification or from a paused/rolled-back state.
func (s *Store) AdvanceStagedCampaign(ctx context.Context, orgID, id uuid.UUID, actorID *uuid.UUID, note string) (StagedCampaignDetail, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var stage, verStatus string
	err = tx.QueryRow(ctx, `
		SELECT rollout_stage, verification_status
		FROM portfolio_update_campaigns
		WHERE org_id = $1 AND id = $2 FOR UPDATE`, orgID, id).Scan(&stage, &verStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return StagedCampaignDetail{}, ErrNotFound
	}
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	var next string
	switch stage {
	case "planned":
		next = "canary"
	case "canary":
		next = "verifying"
	case "verifying":
		if verStatus != "passed" {
			return StagedCampaignDetail{}, fmt.Errorf("%w: verification scan must pass before advancing to rolling_out", ErrConflict)
		}
		next = "rolling_out"
	case "rolling_out":
		next = "completed"
	default:
		return StagedCampaignDetail{}, fmt.Errorf("%w: cannot advance campaign from stage %q", ErrConflict, stage)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE portfolio_update_campaigns SET rollout_stage = $3 WHERE org_id = $1 AND id = $2`,
		orgID, id, next); err != nil {
		return StagedCampaignDetail{}, err
	}
	summary := fmt.Sprintf("Advanced rollout stage %s -> %s", stage, next)
	if note != "" {
		summary += ": " + note
	}
	if err := appendCampaignEvent(ctx, tx, orgID, id, actorID, next, "stage.advanced", summary, map[string]any{"from": stage, "to": next}); err != nil {
		return StagedCampaignDetail{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return StagedCampaignDetail{}, err
	}
	return s.GetStagedCampaign(ctx, orgID, id)
}

// VerifyStagedCampaign records verification scan evidence. On failure it
// automatically pauses the rollout; on success it retires linked P23-05
// mitigation-until-patch rules.
func (s *Store) VerifyStagedCampaign(ctx context.Context, orgID, id uuid.UUID, actorID *uuid.UUID, passed bool, summary string, evidence map[string]any) (StagedCampaignDetail, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return StagedCampaignDetail{}, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var linked []uuid.UUID
	var stage string
	err = tx.QueryRow(ctx, `
		SELECT rollout_stage, linked_mitigation_rule_ids
		FROM portfolio_update_campaigns
		WHERE org_id = $1 AND id = $2 FOR UPDATE`, orgID, id).Scan(&stage, &linked)
	if errors.Is(err, pgx.ErrNoRows) {
		return StagedCampaignDetail{}, 0, ErrNotFound
	}
	if err != nil {
		return StagedCampaignDetail{}, 0, err
	}
	evJSON, _ := json.Marshal(evidence)
	if len(evJSON) == 0 {
		evJSON = []byte(`{}`)
	}

	retired := 0
	if !passed {
		if _, err := tx.Exec(ctx, `
			UPDATE portfolio_update_campaigns
			SET rollout_stage = 'paused', verification_status = 'failed', verification_evidence = $3::jsonb, paused_reason = $4
			WHERE org_id = $1 AND id = $2`, orgID, id, string(evJSON), summary); err != nil {
			return StagedCampaignDetail{}, 0, err
		}
		if err := appendCampaignEvent(ctx, tx, orgID, id, actorID, "paused", "verification.failed", "Verification failed; rollout paused: "+summary, evidence); err != nil {
			return StagedCampaignDetail{}, 0, err
		}
	} else {
		if _, err := tx.Exec(ctx, `
			UPDATE portfolio_update_campaigns
			SET verification_status = 'passed', verification_evidence = $3::jsonb, paused_reason = ''
			WHERE org_id = $1 AND id = $2`, orgID, id, string(evJSON)); err != nil {
			return StagedCampaignDetail{}, 0, err
		}
		if len(linked) > 0 {
			tag, err := tx.Exec(ctx, `
				UPDATE mitigation_rules
				SET status = 'revoked', revoked_by = $3, revoked_at = now(), updated_at = now()
				WHERE org_id = $1 AND id = ANY($2) AND status IN ('draft','active')`,
				orgID, linked, actorID)
			if err != nil {
				return StagedCampaignDetail{}, 0, err
			}
			retired = int(tag.RowsAffected())
		}
		if err := appendCampaignEvent(ctx, tx, orgID, id, actorID, stage, "verification.passed",
			fmt.Sprintf("Verification passed (%d linked mitigation rules retired)", retired),
			map[string]any{"summary": summary, "mitigations_retired": retired}); err != nil {
			return StagedCampaignDetail{}, 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return StagedCampaignDetail{}, 0, err
	}
	detail, err := s.GetStagedCampaign(ctx, orgID, id)
	return detail, retired, err
}

func (s *Store) RollbackStagedCampaign(ctx context.Context, orgID, id uuid.UUID, actorID *uuid.UUID, reason string) (StagedCampaignDetail, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		UPDATE portfolio_update_campaigns
		SET rollout_stage = 'rolled_back', paused_reason = $3
		WHERE org_id = $1 AND id = $2`, orgID, id, reason)
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	if tag.RowsAffected() == 0 {
		return StagedCampaignDetail{}, ErrNotFound
	}
	if err := appendCampaignEvent(ctx, tx, orgID, id, actorID, "rolled_back", "campaign.rolled_back", "Campaign rolled back: "+reason, map[string]any{"reason": reason}); err != nil {
		return StagedCampaignDetail{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return StagedCampaignDetail{}, err
	}
	return s.GetStagedCampaign(ctx, orgID, id)
}

func (s *Store) LinkMitigationToCampaign(ctx context.Context, orgID, campaignID, ruleID uuid.UUID, actorID *uuid.UUID) (StagedCampaignDetail, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mitigation_rules WHERE org_id = $1 AND id = $2)`, orgID, ruleID).Scan(&exists); err != nil {
		return StagedCampaignDetail{}, err
	}
	if !exists {
		return StagedCampaignDetail{}, ErrNotFound
	}
	var stage string
	err = tx.QueryRow(ctx, `
		UPDATE portfolio_update_campaigns
		SET linked_mitigation_rule_ids = CASE
			WHEN $3 = ANY(linked_mitigation_rule_ids) THEN linked_mitigation_rule_ids
			ELSE array_append(linked_mitigation_rule_ids, $3)
		END
		WHERE org_id = $1 AND id = $2
		RETURNING rollout_stage`, orgID, campaignID, ruleID).Scan(&stage)
	if errors.Is(err, pgx.ErrNoRows) {
		return StagedCampaignDetail{}, ErrNotFound
	}
	if err != nil {
		return StagedCampaignDetail{}, err
	}
	if err := appendCampaignEvent(ctx, tx, orgID, campaignID, actorID, stage, "mitigation.linked",
		"Linked mitigation rule "+ruleID.String()+" until patch verification passes",
		map[string]any{"mitigation_rule_id": ruleID.String()}); err != nil {
		return StagedCampaignDetail{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return StagedCampaignDetail{}, err
	}
	return s.GetStagedCampaign(ctx, orgID, campaignID)
}

// RemediationEffectiveness computes event-backed remediation KPIs for an org.
func (s *Store) RemediationEffectiveness(ctx context.Context, orgID uuid.UUID) (RemediationEffectivenessReport, error) {
	rep := RemediationEffectivenessReport{
		DataNote: "Computed strictly from recorded campaign, update-request, assessment, and mitigation events; null indicates insufficient samples.",
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE rollout_stage = 'completed')::int,
			COUNT(*) FILTER (WHERE rollout_stage = 'paused')::int,
			COUNT(*) FILTER (WHERE rollout_stage = 'rolled_back')::int
		FROM portfolio_update_campaigns
		WHERE org_id = $1`, orgID).Scan(
		&rep.TotalCampaigns, &rep.CompletedCampaigns, &rep.PausedCampaigns, &rep.RolledBackCampaigns); err != nil {
		return rep, err
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE status = 'pr_opened')::int,
			COUNT(*) FILTER (WHERE status = 'failed')::int,
			AVG(EXTRACT(EPOCH FROM (updated_at - created_at)) / 3600.0) FILTER (WHERE status = 'pr_opened')
		FROM update_requests
		WHERE org_id = $1`, orgID).Scan(
		&rep.TotalUpdateRequests, &rep.PROpenedRequests, &rep.FailedUpdateRequests, &rep.MeanTimeToPatchHours); err != nil {
		return rep, err
	}
	if rep.TotalUpdateRequests > 0 {
		rate := float64(rep.PROpenedRequests) / float64(rep.TotalUpdateRequests)
		rep.FixAcceptanceRate = &rate
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE state = 'not_affected' AND justification ILIKE '%false%')::int,
			COUNT(*) FILTER (WHERE state = 'not_affected')::int
		FROM finding_assessments
		WHERE org_id = $1`, orgID).Scan(&rep.FalsePositiveFeedback, &rep.NotAffectedFeedback); err != nil {
		return rep, err
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*)::int
		FROM remediation_campaign_events
		WHERE org_id = $1 AND event_type = 'verification.passed' AND COALESCE((metadata->>'mitigations_retired')::int, 0) > 0`,
		orgID).Scan(&rep.MitigationsRetired); err != nil {
		return rep, err
	}
	return rep, nil
}
