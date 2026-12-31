package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/ai"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/google/uuid"
)

var errProvider = errors.New("AI provider request failed")
var errProviderKey = errors.New("AI provider key unavailable")

func (s *Server) callAI(ctx context.Context, p store.AIProvider, project *uuid.UUID, kind string, req ai.Request, validate func(string) error) (store.AIUsage, error) {
	u := store.AIUsage{OrgID: p.OrgID, ProviderID: &p.ID, ProjectID: project, UseCase: kind, Model: req.Model, Protocol: p.Protocol}
	if !p.Enabled {
		return u, store.ErrAIDisabled
	}
	if err := ai.CheckOffline(p.BaseURL); err != nil {
		return u, err
	}
	conn := ai.Connection{Preset: p.Preset, Protocol: ai.Protocol(p.Protocol), BaseURL: p.BaseURL, Model: req.Model, APIVersion: p.APIVersion, Timeout: 20 * time.Second}
	if p.HasAPIKey {
		if s.Cipher == nil {
			return u, errProviderKey
		}
		key, err := s.Cipher.Decrypt(p.APIKeyCiphertext, p.APIKeyNonce)
		if err != nil {
			return u, errProviderKey
		}
		conn.APIKey = key
	}
	var price ai.Pricing
	for _, rate := range s.Cfg.AIPrices {
		if rate.Provider == p.ID.String() && rate.Model == req.Model {
			price = rate
			break
		}
	}
	// Reserve one input token per UTF-8 byte plus framing and the full output cap.
	u.InputTokens = int64(len(req.System) + 256)
	for _, m := range req.Messages {
		u.InputTokens += int64(len(m.Content) + 64)
	}
	u.OutputTokens = int64(req.MaxTokens)
	u.PricingVersion, u.PricingSource, u.PricingDate = price.Version, price.Source, price.EffectiveDate
	ceiling := price
	ceiling.InputUSDPerMillion = max(price.InputUSDPerMillion, price.CachedInputUSDPerMillion)
	u.CostMicros, u.CostKnown = ai.CostMicros(ai.Usage{InputTokens: u.InputTokens, OutputTokens: u.OutputTokens}, ceiling)
	if err := s.Store.ReserveAI(ctx, &u, p); err != nil {
		if errors.Is(err, store.ErrAIBudget) {
			s.Store.AuditWithMeta(ctx, p.OrgID, nil, "ai.budget_blocked", u.ID.String(), map[string]any{"provider_id": p.ID, "use_case": kind, "project_id": project})
		}
		return u, err
	}
	start := time.Now()
	resp, err := ai.Complete(ctx, conn, req)
	u.LatencyMS = int(time.Since(start).Milliseconds())
	u.Status = "ok"
	v := resp.Usage
	if err != nil {
		err = errProvider
	} else if conn.APIKey != "" && strings.Contains(resp.Text, conn.APIKey) {
		err = ai.ErrInvalidDraft
	} else if validate != nil {
		err = validate(resp.Text)
	}
	if v.InputTokens > 0 && v.InputTokens <= 1e8 && v.OutputTokens > 0 && v.OutputTokens <= 1e8 && v.CachedInputTokens >= 0 && v.CachedInputTokens <= v.InputTokens && v.ReasoningTokens >= 0 && v.ReasoningTokens <= v.OutputTokens {
		u.InputTokens, u.OutputTokens, u.CachedInputTokens, u.ReasoningTokens = v.InputTokens, v.OutputTokens, v.CachedInputTokens, v.ReasoningTokens
		u.CostMicros, u.CostKnown = ai.CostMicros(v, price)
	} else {
		u.EstimatedTokens = true
	}
	if err != nil {
		u.Status = "error"
		u.Error = err.Error()
	}
	// A cancelled browser request must not lose the charge.
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if dbErr := s.Store.SettleAI(settle, u, p); dbErr != nil {
		return u, dbErr
	}
	s.Store.AuditWithMeta(settle, p.OrgID, nil, "ai.call", u.ID.String(), map[string]any{"status": u.Status, "provider_id": p.ID, "project_id": project, "use_case": kind, "estimated_tokens": u.EstimatedTokens, "budget_warning": u.BudgetWarning})
	return u, err
}
