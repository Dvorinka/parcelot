package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AIProvider is an org-scoped optional AI provider connection. Sealed key
// bytes never serialize to API responses or logs.
type AIProvider struct {
	ID               uuid.UUID  `json:"id"`
	OrgID            uuid.UUID  `json:"org_id"`
	Name             string     `json:"name"`
	Preset           string     `json:"preset"`
	Protocol         string     `json:"protocol"`
	BaseURL          string     `json:"base_url"`
	Model            string     `json:"model"`
	APIVersion       string     `json:"api_version"`
	Enabled          bool       `json:"enabled"`
	Status           string     `json:"status"`
	LastError        string     `json:"last_error"`
	LastTestedAt     *time.Time `json:"last_tested_at"`
	CreatedBy        *uuid.UUID `json:"created_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	HasAPIKey        bool       `json:"has_api_key"`
	APIKeyCiphertext []byte     `json:"-"`
	APIKeyNonce      []byte     `json:"-"`
}

const aiProviderColumns = `id, org_id, name, preset, protocol, base_url, model, api_version,
	enabled, status, last_error, last_tested_at, created_by, created_at, updated_at,
	api_key_ciphertext, api_key_nonce`

func scanAIProvider(row interface{ Scan(...any) error }) (AIProvider, error) {
	var p AIProvider
	err := row.Scan(&p.ID, &p.OrgID, &p.Name, &p.Preset, &p.Protocol, &p.BaseURL,
		&p.Model, &p.APIVersion, &p.Enabled, &p.Status, &p.LastError, &p.LastTestedAt,
		&p.CreatedBy, &p.CreatedAt, &p.UpdatedAt, &p.APIKeyCiphertext, &p.APIKeyNonce)
	p.HasAPIKey = len(p.APIKeyCiphertext) > 0
	return p, err
}

// CreateAIProvider inserts an org-scoped provider connection.
func (s *Store) CreateAIProvider(ctx context.Context, p AIProvider) (AIProvider, error) {
	p.APIKeyCiphertext = nonNilBytes(p.APIKeyCiphertext)
	p.APIKeyNonce = nonNilBytes(p.APIKeyNonce)
	created, err := scanAIProvider(s.pool.QueryRow(ctx, `
		INSERT INTO ai_providers (org_id, name, preset, protocol, base_url, model, api_version,
			enabled, status, created_by, api_key_ciphertext, api_key_nonce)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		RETURNING `+aiProviderColumns,
		p.OrgID, p.Name, p.Preset, p.Protocol, p.BaseURL, p.Model, p.APIVersion,
		p.Enabled, p.Status, p.CreatedBy, p.APIKeyCiphertext, p.APIKeyNonce))
	if err != nil {
		if isUniqueViolation(err) {
			return AIProvider{}, ErrExists
		}
		return AIProvider{}, err
	}
	return created, nil
}

// ListAIProviders returns org-scoped provider connections in stable order.
func (s *Store) ListAIProviders(ctx context.Context, orgID uuid.UUID) ([]AIProvider, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+aiProviderColumns+` FROM ai_providers WHERE org_id=$1 ORDER BY name, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIProvider{}
	for rows.Next() {
		p, err := scanAIProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AIProviderByID returns one org-scoped provider connection.
func (s *Store) AIProviderByID(ctx context.Context, orgID, id uuid.UUID) (AIProvider, error) {
	p, err := scanAIProvider(s.pool.QueryRow(ctx, `SELECT `+aiProviderColumns+` FROM ai_providers WHERE org_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return AIProvider{}, ErrNotFound
	}
	return p, err
}

// UpdateAIProvider updates mutable provider fields and sealed key material.
func (s *Store) UpdateAIProvider(ctx context.Context, p AIProvider) (AIProvider, error) {
	p.APIKeyCiphertext = nonNilBytes(p.APIKeyCiphertext)
	p.APIKeyNonce = nonNilBytes(p.APIKeyNonce)
	updated, err := scanAIProvider(s.pool.QueryRow(ctx, `
		UPDATE ai_providers SET name=$3, preset=$4, protocol=$5, base_url=$6, model=$7,
			api_version=$8, enabled=$9, status=$10, last_error=$11,
			api_key_ciphertext=$12, api_key_nonce=$13, updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+aiProviderColumns,
		p.OrgID, p.ID, p.Name, p.Preset, p.Protocol, p.BaseURL, p.Model, p.APIVersion,
		p.Enabled, p.Status, p.LastError, p.APIKeyCiphertext, p.APIKeyNonce))
	if errors.Is(err, pgx.ErrNoRows) {
		return AIProvider{}, ErrNotFound
	}
	if err != nil {
		if isUniqueViolation(err) {
			return AIProvider{}, ErrExists
		}
		return AIProvider{}, err
	}
	return updated, nil
}

// DeleteAIProvider removes one org-scoped provider connection.
func (s *Store) DeleteAIProvider(ctx context.Context, orgID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ai_providers WHERE org_id=$1 AND id=$2`, orgID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAIProviderTestResult updates status/error and last-tested time.
func (s *Store) SetAIProviderTestResult(ctx context.Context, orgID, id uuid.UUID, status, errText string) (AIProvider, error) {
	p, err := scanAIProvider(s.pool.QueryRow(ctx, `
		UPDATE ai_providers SET status=$3, last_error=$4, last_tested_at=now(), updated_at=now()
		WHERE org_id=$1 AND id=$2
		RETURNING `+aiProviderColumns, orgID, id, status, errText))
	if errors.Is(err, pgx.ErrNoRows) {
		return AIProvider{}, ErrNotFound
	}
	return p, err
}

// AIPolicy is the org default (ProjectID nil) or project override AI policy,
// including use-case scope and token/cost budgets. Disabled by default.
type AIPolicy struct {
	ID                     uuid.UUID       `json:"id"`
	OrgID                  uuid.UUID       `json:"org_id"`
	ProjectID              *uuid.UUID      `json:"project_id"`
	Enabled                bool            `json:"enabled"`
	AllProjects            bool            `json:"all_projects"`
	UseCases               []string        `json:"use_cases"`
	ModelOverrides         json.RawMessage `json:"model_overrides"`
	DailyTokenLimit        int64           `json:"daily_token_limit"`
	MonthlyTokenLimit      int64           `json:"monthly_token_limit"`
	DailyCostMicrosLimit   int64           `json:"daily_cost_micros_limit"`
	MonthlyCostMicrosLimit int64           `json:"monthly_cost_micros_limit"`
	HardStop               bool            `json:"hard_stop"`
	AlertThreshold         float64         `json:"alert_threshold"`
	UpdatedBy              *uuid.UUID      `json:"updated_by,omitempty"`
	CreatedAt              time.Time       `json:"created_at"`
	UpdatedAt              time.Time       `json:"updated_at"`
}

const aiPolicyColumns = `id, org_id, project_id, enabled, all_projects, use_cases, model_overrides,
	daily_token_limit, monthly_token_limit, daily_cost_micros_limit, monthly_cost_micros_limit,
	hard_stop, alert_threshold, updated_by, created_at, updated_at`

func scanAIPolicy(row interface{ Scan(...any) error }) (AIPolicy, error) {
	var p AIPolicy
	var rawOverrides []byte
	err := row.Scan(&p.ID, &p.OrgID, &p.ProjectID, &p.Enabled, &p.AllProjects, &p.UseCases, &rawOverrides,
		&p.DailyTokenLimit, &p.MonthlyTokenLimit, &p.DailyCostMicrosLimit, &p.MonthlyCostMicrosLimit,
		&p.HardStop, &p.AlertThreshold, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt)
	if rawOverrides != nil {
		p.ModelOverrides = json.RawMessage(rawOverrides)
	} else {
		p.ModelOverrides = json.RawMessage("{}")
	}
	return p, err
}

// UpsertAIPolicy inserts or updates an org/project policy row.
func (s *Store) UpsertAIPolicy(ctx context.Context, p AIPolicy) (AIPolicy, error) {
	if len(p.UseCases) == 0 {
		p.UseCases = []string{}
	}
	overrides := p.ModelOverrides
	if len(overrides) == 0 {
		overrides = json.RawMessage("{}")
	}
	if p.AlertThreshold <= 0 || p.AlertThreshold > 1 {
		p.AlertThreshold = 0.8
	}
	updated, err := scanAIPolicy(s.pool.QueryRow(ctx, `
		INSERT INTO ai_policies (org_id, project_id, enabled, all_projects, use_cases,
			model_overrides, daily_token_limit, monthly_token_limit, daily_cost_micros_limit,
			monthly_cost_micros_limit, hard_stop, alert_threshold, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (org_id, (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid)))
		DO UPDATE SET enabled=EXCLUDED.enabled, all_projects=EXCLUDED.all_projects,
			use_cases=EXCLUDED.use_cases, model_overrides=EXCLUDED.model_overrides,
			daily_token_limit=EXCLUDED.daily_token_limit, monthly_token_limit=EXCLUDED.monthly_token_limit,
			daily_cost_micros_limit=EXCLUDED.daily_cost_micros_limit,
			monthly_cost_micros_limit=EXCLUDED.monthly_cost_micros_limit,
			hard_stop=EXCLUDED.hard_stop, alert_threshold=EXCLUDED.alert_threshold,
			updated_by=EXCLUDED.updated_by, updated_at=now()
		RETURNING `+aiPolicyColumns,
		p.OrgID, p.ProjectID, p.Enabled, p.AllProjects, p.UseCases, string(overrides),
		p.DailyTokenLimit, p.MonthlyTokenLimit, p.DailyCostMicrosLimit, p.MonthlyCostMicrosLimit,
		p.HardStop, p.AlertThreshold, p.UpdatedBy))
	if err != nil {
		return AIPolicy{}, err
	}
	return updated, nil
}

// AIPolicyByScope returns the policy for org default or a project. ErrNotFound
// means no row exists yet (default = disabled).
func (s *Store) AIPolicyByScope(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID) (AIPolicy, error) {
	var p AIPolicy
	var err error
	if projectID == nil {
		p, err = scanAIPolicy(s.pool.QueryRow(ctx, `SELECT `+aiPolicyColumns+` FROM ai_policies WHERE org_id=$1 AND project_id IS NULL`, orgID))
	} else {
		p, err = scanAIPolicy(s.pool.QueryRow(ctx, `SELECT `+aiPolicyColumns+` FROM ai_policies WHERE org_id=$1 AND project_id=$2`, orgID, *projectID))
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return AIPolicy{}, ErrNotFound
	}
	return p, err
}

// ListAIPolicies returns org default plus project policies.
func (s *Store) ListAIPolicies(ctx context.Context, orgID uuid.UUID) ([]AIPolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+aiPolicyColumns+` FROM ai_policies WHERE org_id=$1 ORDER BY project_id NULLS FIRST, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIPolicy{}
	for rows.Next() {
		p, err := scanAIPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AIUsage is one append-only AI provider call record.
type AIUsage struct {
	ID                uuid.UUID  `json:"id"`
	OrgID             uuid.UUID  `json:"org_id"`
	ProviderID        *uuid.UUID `json:"provider_id,omitempty"`
	ProjectID         *uuid.UUID `json:"project_id,omitempty"`
	UseCase           string     `json:"use_case"`
	Model             string     `json:"model"`
	Protocol          string     `json:"protocol"`
	InputTokens       int64      `json:"input_tokens"`
	OutputTokens      int64      `json:"output_tokens"`
	CachedInputTokens int64      `json:"cached_input_tokens"`
	ReasoningTokens   int64      `json:"reasoning_tokens"`
	CostMicros        int64      `json:"cost_micros"`
	CostKnown         bool       `json:"cost_known"`
	PricingVersion    string     `json:"pricing_version"`
	Status            string     `json:"status"`
	HTTPStatus        int        `json:"http_status"`
	LatencyMS         int        `json:"latency_ms"`
	Error             string     `json:"error"`
	ProviderRequestID string     `json:"provider_request_id"`
	CreatedAt         time.Time  `json:"created_at"`
}

// RecordAIUsage appends one usage ledger row.
func (s *Store) RecordAIUsage(ctx context.Context, u AIUsage) (AIUsage, error) {
	var created AIUsage
	err := s.pool.QueryRow(ctx, `
		INSERT INTO ai_usage (org_id, provider_id, project_id, use_case, model, protocol,
			input_tokens, output_tokens, cached_input_tokens, reasoning_tokens, cost_micros,
			cost_known, pricing_version, status, http_status, latency_ms, error, provider_request_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		RETURNING id, org_id, provider_id, project_id, use_case, model, protocol,
			input_tokens, output_tokens, cached_input_tokens, reasoning_tokens, cost_micros,
			cost_known, pricing_version, status, http_status, latency_ms, error, provider_request_id, created_at`,
		u.OrgID, u.ProviderID, u.ProjectID, u.UseCase, u.Model, u.Protocol,
		u.InputTokens, u.OutputTokens, u.CachedInputTokens, u.ReasoningTokens, u.CostMicros,
		u.CostKnown, u.PricingVersion, u.Status, u.HTTPStatus, u.LatencyMS, u.Error, u.ProviderRequestID,
	).Scan(&created.ID, &created.OrgID, &created.ProviderID, &created.ProjectID, &created.UseCase,
		&created.Model, &created.Protocol, &created.InputTokens, &created.OutputTokens,
		&created.CachedInputTokens, &created.ReasoningTokens, &created.CostMicros,
		&created.CostKnown, &created.PricingVersion, &created.Status, &created.HTTPStatus,
		&created.LatencyMS, &created.Error, &created.ProviderRequestID, &created.CreatedAt)
	return created, err
}

// AIUsageTotals aggregates usage counters.
type AIUsageTotals struct {
	Requests            int64 `json:"requests"`
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CachedInputTokens   int64 `json:"cached_input_tokens"`
	ReasoningTokens     int64 `json:"reasoning_tokens"`
	TotalTokens         int64 `json:"total_tokens"`
	CostMicros          int64 `json:"cost_micros"`
	CostKnownRequests   int64 `json:"cost_known_requests"`
	CostUnknownRequests int64 `json:"cost_unknown_requests"`
	ErrorRequests       int64 `json:"error_requests"`
}

// AIUsageGroup is one usage slice (by use case or provider).
type AIUsageGroup struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	AIUsageTotals
}

// AIUsageSummary is the org-scoped usage summary.
type AIUsageSummary struct {
	Totals     AIUsageTotals  `json:"totals"`
	ByUseCase  []AIUsageGroup `json:"by_use_case"`
	ByProvider []AIUsageGroup `json:"by_provider"`
}

func aiUsageArgs(orgID uuid.UUID, projectID *uuid.UUID, useCase string) []any {
	var projectArg any
	if projectID != nil {
		projectArg = *projectID
	}
	return []any{orgID, projectArg, useCase}
}

// AIUsageSummary aggregates usage for an org, optionally filtered by project
// and/or use case. Tokens are summed; cost only counts rows with known pricing.
func (s *Store) AIUsageSummary(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, useCase string) (AIUsageSummary, error) {
	args := aiUsageArgs(orgID, projectID, useCase)
	filter := `WHERE org_id=$1 AND ($2::uuid IS NULL OR project_id=$2) AND ($3='' OR use_case=$3)`
	summary := AIUsageSummary{ByUseCase: []AIUsageGroup{}, ByProvider: []AIUsageGroup{}}
	row := s.pool.QueryRow(ctx, `
		SELECT count(*),
			COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
			COALESCE(sum(cached_input_tokens),0), COALESCE(sum(reasoning_tokens),0),
			COALESCE(sum(input_tokens+output_tokens),0),
			COALESCE(sum(CASE WHEN cost_known THEN cost_micros ELSE 0 END),0),
			count(*) FILTER (WHERE cost_known),
			count(*) FILTER (WHERE NOT cost_known),
			count(*) FILTER (WHERE status <> 'ok')
		FROM ai_usage `+filter, args...)
	if err := row.Scan(&summary.Totals.Requests, &summary.Totals.InputTokens, &summary.Totals.OutputTokens,
		&summary.Totals.CachedInputTokens, &summary.Totals.ReasoningTokens, &summary.Totals.TotalTokens,
		&summary.Totals.CostMicros, &summary.Totals.CostKnownRequests, &summary.Totals.CostUnknownRequests,
		&summary.Totals.ErrorRequests); err != nil {
		return summary, err
	}
	useCaseRows, err := s.pool.Query(ctx, `
		SELECT use_case, count(*),
			COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
			COALESCE(sum(cached_input_tokens),0), COALESCE(sum(reasoning_tokens),0),
			COALESCE(sum(input_tokens+output_tokens),0),
			COALESCE(sum(CASE WHEN cost_known THEN cost_micros ELSE 0 END),0),
			count(*) FILTER (WHERE cost_known), count(*) FILTER (WHERE NOT cost_known),
			count(*) FILTER (WHERE status <> 'ok')
		FROM ai_usage `+filter+` GROUP BY use_case ORDER BY use_case`, args...)
	if err != nil {
		return summary, err
	}
	defer useCaseRows.Close()
	for useCaseRows.Next() {
		var g AIUsageGroup
		if err := useCaseRows.Scan(&g.Key, &g.Requests, &g.InputTokens, &g.OutputTokens,
			&g.CachedInputTokens, &g.ReasoningTokens, &g.TotalTokens, &g.CostMicros,
			&g.CostKnownRequests, &g.CostUnknownRequests, &g.ErrorRequests); err != nil {
			return summary, err
		}
		summary.ByUseCase = append(summary.ByUseCase, g)
	}
	if err := useCaseRows.Err(); err != nil {
		return summary, err
	}
	providerRows, err := s.pool.Query(ctx, `
		SELECT COALESCE(u.provider_id::text, ''), COALESCE(p.name, 'deleted'),
			count(*),
			COALESCE(sum(u.input_tokens),0), COALESCE(sum(u.output_tokens),0),
			COALESCE(sum(u.cached_input_tokens),0), COALESCE(sum(u.reasoning_tokens),0),
			COALESCE(sum(u.input_tokens+u.output_tokens),0),
			COALESCE(sum(CASE WHEN u.cost_known THEN u.cost_micros ELSE 0 END),0),
			count(*) FILTER (WHERE u.cost_known), count(*) FILTER (WHERE NOT u.cost_known),
			count(*) FILTER (WHERE u.status <> 'ok')
		FROM ai_usage u LEFT JOIN ai_providers p ON p.id=u.provider_id
		WHERE u.org_id=$1 AND ($2::uuid IS NULL OR u.project_id=$2) AND ($3='' OR u.use_case=$3)
		GROUP BY u.provider_id, p.name ORDER BY COALESCE(p.name, 'deleted'), COALESCE(u.provider_id::text, '')`, args...)
	if err != nil {
		return summary, err
	}
	defer providerRows.Close()
	for providerRows.Next() {
		var g AIUsageGroup
		if err := providerRows.Scan(&g.Key, &g.Label, &g.Requests, &g.InputTokens, &g.OutputTokens,
			&g.CachedInputTokens, &g.ReasoningTokens, &g.TotalTokens, &g.CostMicros,
			&g.CostKnownRequests, &g.CostUnknownRequests, &g.ErrorRequests); err != nil {
			return summary, err
		}
		summary.ByProvider = append(summary.ByProvider, g)
	}
	return summary, providerRows.Err()
}
