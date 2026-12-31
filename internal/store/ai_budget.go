package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/dvorinka/parcelot/internal/ai"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrAIDisabled = errors.New("AI provider or use case disabled for this project")
	ErrAIBudget   = errors.New("AI budget would be exceeded or required pricing is unavailable")
	ErrAIChanged  = errors.New("AI configuration changed, request a new draft")
)

// A project may narrow the org allowlist or opt in if all_projects is off.
// An explicit disabled override always takes precedence over inheritance.
func AIModel(policies []AIPolicy, project uuid.UUID, useCase, model string) (string, error) {
	var org, override *AIPolicy
	for i := range policies {
		p := &policies[i]
		if p.ProjectID == nil {
			org = p
		} else if *p.ProjectID == project {
			override = p
		}
	}
	if org == nil || (!org.AllProjects && override == nil) {
		return "", ErrAIDisabled
	}
	for _, p := range []*AIPolicy{org, override} {
		if p == nil {
			continue
		}
		if !p.Enabled || (p.ProjectID == nil || len(p.UseCases) > 0) && !slices.Contains(p.UseCases, useCase) {
			return "", ErrAIDisabled
		}
		var models map[string]string
		if len(p.ModelOverrides) > 0 {
			if err := json.Unmarshal(p.ModelOverrides, &models); err != nil {
				return "", err
			}
		}
		if models[useCase] != "" {
			model = models[useCase]
		}
	}
	return model, nil
}

func (s *Store) AIProjectPolicies(ctx context.Context, org, project uuid.UUID) ([]AIPolicy, error) {
	return aiProjectPolicies(ctx, s.pool, org, project)
}

func aiProjectPolicies(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, org, project uuid.UUID) ([]AIPolicy, error) {
	rows, err := q.Query(ctx, `SELECT `+aiPolicyColumns+` FROM ai_policies WHERE org_id=$1 AND (project_id IS NULL OR project_id=$2) ORDER BY project_id NULLS FIRST`, org, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var policies []AIPolicy
	for rows.Next() {
		p, err := scanAIPolicy(rows)
		if err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

func checkAILimits(ctx context.Context, tx pgx.Tx, u *AIUsage, p AIPolicy, kind string, limits AILimits) error {
	tokens := u.InputTokens + u.OutputTokens
	if limits.RequestTokens > 0 && tokens > limits.RequestTokens || limits.RequestCost > 0 && (!u.CostKnown || u.CostMicros > limits.RequestCost) {
		return ErrAIBudget
	}
	for _, b := range []ai.Budget{
		{Period: "day", TokenLimit: limits.DayTokens, CostMicrosLimit: limits.DayCost},
		{Period: "month", TokenLimit: limits.MonthTokens, CostMicrosLimit: limits.MonthCost},
	} {
		if b.TokenLimit == 0 && b.CostMicrosLimit == 0 {
			continue
		}
		b.AlertThreshold = p.AlertThreshold
		var used, cost int64
		var unknown bool
		err := tx.QueryRow(ctx, `SELECT COALESCE(sum(input_tokens+output_tokens),0),COALESCE(sum(cost_micros),0),COALESCE(bool_or(NOT cost_known),false)
   FROM ai_usage WHERE org_id=$1 AND ($2::uuid IS NULL OR project_id=$2) AND ($3='' OR use_case=$3)
   AND status <> 'blocked' AND created_at>=date_trunc($4::text,statement_timestamp(),'UTC')`, u.OrgID, p.ProjectID, kind, b.Period).Scan(&used, &cost, &unknown)
		if err != nil {
			return err
		}
		uncertain := b.CostMicrosLimit > 0 && (unknown || !u.CostKnown)
		if p.HardStop && (uncertain || b.TokenLimit > 0 && tokens > b.TokenLimit-used || b.CostMicrosLimit > 0 && u.CostMicros > b.CostMicrosLimit-cost) {
			return ErrAIBudget
		}
		u.BudgetWarning = u.BudgetWarning || uncertain || b.Warning(used+tokens, cost+u.CostMicros)
	}
	return nil
}

// Lock only during admission. Reserved usage counts against all overlapping
// limits even if a process crashes before it can settle the provider response.
func (s *Store) ReserveAI(ctx context.Context, u *AIUsage, provider AIProvider) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "ai:"+u.OrgID.String()); err != nil {
		return err
	}
	var enabled bool
	var updated time.Time
	err = tx.QueryRow(ctx, `SELECT enabled,updated_at FROM ai_providers WHERE org_id=$1 AND id=$2 FOR SHARE`, u.OrgID, provider.ID).Scan(&enabled, &updated)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrAIDisabled
	}
	if !provider.UpdatedAt.Equal(updated) {
		return ErrAIChanged
	}
	var project uuid.UUID
	if u.ProjectID != nil {
		project = *u.ProjectID
	}
	policies, err := aiProjectPolicies(ctx, tx, u.OrgID, project)
	if err != nil {
		return err
	}
	if u.ProjectID != nil {
		model, err := AIModel(policies, project, u.UseCase, provider.Model)
		if err != nil {
			return err
		}
		if model != u.Model {
			return ErrAIChanged
		}
	} else if u.UseCase != "connection_test" {
		return ErrAIDisabled
	}
	u.Status = "reserved"
	for _, p := range policies {
		err = checkAILimits(ctx, tx, u, p, "", AILimits{DayTokens: p.DailyTokenLimit, MonthTokens: p.MonthlyTokenLimit, DayCost: p.DailyCostMicrosLimit, MonthCost: p.MonthlyCostMicrosLimit})
		if limit, ok := p.UseCaseLimits[u.UseCase]; err == nil && ok {
			err = checkAILimits(ctx, tx, u, p, u.UseCase, limit)
		}
		if errors.Is(err, ErrAIBudget) {
			u.Status = "blocked"
			u.Error = err.Error()
			u.InputTokens = 0
			u.OutputTokens = 0
			u.CostMicros = 0
			u.BudgetWarning = true
			break
		}
		if err != nil {
			return err
		}
	}
	err = tx.QueryRow(ctx, `INSERT INTO ai_usage(org_id,project_id,provider_id,use_case,model,protocol,input_tokens,output_tokens,cost_micros,cost_known,pricing_version,pricing_source,pricing_date,status,error,budget_warning,estimated_tokens,created_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,true,statement_timestamp()) RETURNING id`, u.OrgID, u.ProjectID, provider.ID, u.UseCase, u.Model, provider.Protocol, u.InputTokens, u.OutputTokens, u.CostMicros, u.CostKnown, u.PricingVersion, u.PricingSource, u.PricingDate, u.Status, u.Error, u.BudgetWarning).Scan(&u.ID)
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	if u.Status == "blocked" {
		return ErrAIBudget
	}
	return nil
}

func (s *Store) SettleAI(ctx context.Context, u AIUsage, provider AIProvider) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE ai_usage SET input_tokens=$3,output_tokens=$4,cached_input_tokens=$5,reasoning_tokens=$6,
 cost_micros=$7,status=$8,error=$9,latency_ms=$10,estimated_tokens=$11 WHERE org_id=$1 AND id=$2 AND status='reserved'`,
		u.OrgID, u.ID, u.InputTokens, u.OutputTokens, u.CachedInputTokens, u.ReasoningTokens, u.CostMicros, u.Status, u.Error, u.LatencyMS, u.EstimatedTokens)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	_, err = tx.Exec(ctx, `UPDATE ai_providers SET
 consecutive_failures=CASE WHEN $3='ok' THEN 0 ELSE consecutive_failures+1 END,
 enabled=NOT ($3='error' AND consecutive_failures>=2),
 status=CASE WHEN $3='error' AND consecutive_failures>=2 THEN 'disabled' ELSE $3 END,
 last_error=$4,last_tested_at=CASE WHEN $5 THEN now() ELSE last_tested_at END
 WHERE org_id=$1 AND id=$2 AND enabled AND updated_at=$6`, u.OrgID, provider.ID, u.Status, u.Error, u.UseCase == "connection_test", provider.UpdatedAt)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
