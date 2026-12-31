package ai

import (
	"math"
	"strings"
)

// UseCase is a scoped way an operator may opt into AI enhancement.
type UseCase string

const (
	UseCaseTriageExplanation UseCase = "triage_explanation"
	UseCasePRDraft           UseCase = "pr_draft"
	UseCaseIssueDraft        UseCase = "issue_draft"
	UseCaseIntelAnalysis     UseCase = "intel_analysis"
	UseCaseCodebaseContext   UseCase = "codebase_context"
	UseCaseRemediationPlan   UseCase = "remediation_plan"
	UseCaseReleaseNotes      UseCase = "release_notes"
)

// UseCases returns every supported use case.
func UseCases() []UseCase {
	return []UseCase{
		UseCaseTriageExplanation,
		UseCasePRDraft,
		UseCaseIssueDraft,
		UseCaseIntelAnalysis,
		UseCaseCodebaseContext,
		UseCaseRemediationPlan,
		UseCaseReleaseNotes,
	}
}

// ScopePolicy controls whether AI is enabled for a project and use case. All
// flags default to false (off) until an operator explicitly enables them.
type ScopePolicy struct {
	OrgEnabled  bool
	AllProjects bool
	ProjectIDs  map[string]bool
	UseCases    map[UseCase]bool
}

// Allowed reports whether AI enhancement is allowed for a project/use case.
func (p ScopePolicy) Allowed(projectID string, useCase UseCase) bool {
	if !p.OrgEnabled {
		return false
	}
	if !p.AllProjects && !p.ProjectIDs[projectID] {
		return false
	}
	return p.UseCases[useCase]
}

// Pricing is a versioned per-million-token price book entry. Prices are in USD
// per 1,000,000 tokens. Known=false means cost is unknown (still token-capped).
type Pricing struct {
	Provider                 string  `json:"provider"`
	Model                    string  `json:"model"`
	InputUSDPerMillion       float64 `json:"input_usd_per_million"`
	OutputUSDPerMillion      float64 `json:"output_usd_per_million"`
	CachedInputUSDPerMillion float64 `json:"cached_input_usd_per_million,omitempty"`
	Known                    bool    `json:"known"`
	Version                  string  `json:"version"`
	EffectiveDate            string  `json:"effective_date"`
	Source                   string  `json:"source"`
}

// CostMicros returns estimated cost in micro-USD, or known=false when pricing
// is unavailable. Because price is USD per 1M tokens, tokens * price equals
// micro-USD directly.
func CostMicros(usage Usage, pricing Pricing) (int64, bool) {
	if !pricing.Known {
		return 0, false
	}
	input := usage.InputTokens
	cached := usage.CachedInputTokens
	if cached < 0 {
		cached = 0
	}
	if cached > input {
		cached = input
	}
	uncached := input - cached
	cachedRate := pricing.CachedInputUSDPerMillion
	if cachedRate <= 0 {
		cachedRate = pricing.InputUSDPerMillion
		uncached = input
		cached = 0
	}
	micros := float64(uncached)*pricing.InputUSDPerMillion +
		float64(cached)*cachedRate +
		float64(usage.OutputTokens)*pricing.OutputUSDPerMillion
	if micros < 0 {
		micros = 0
	}
	return int64(math.Round(micros)), true
}

// Budget enforces token and cost limits for one scope/period. The caller must
// reserve atomically in the database before a call; these helpers implement
// the shared decision semantics for UI/CLI/MCP/tests.
type Budget struct {
	Scope           string  `json:"scope"`
	Period          string  `json:"period"` // day or month
	TokenLimit      int64   `json:"token_limit"`
	CostMicrosLimit int64   `json:"cost_micros_limit"`
	AlertThreshold  float64 `json:"alert_threshold"` // 0 < x <= 1, default 0.8
	HardStop        bool    `json:"hard_stop"`
}

// Exceeded reports whether current spend has reached/exceeded either limit.
// A zero limit means unlimited for that dimension.
func (b Budget) Exceeded(tokens, costMicros int64) bool {
	if b.TokenLimit > 0 && tokens >= b.TokenLimit {
		return true
	}
	if b.CostMicrosLimit > 0 && costMicros >= b.CostMicrosLimit {
		return true
	}
	return false
}

// Warning reports whether current spend crossed the soft alert threshold.
func (b Budget) Warning(tokens, costMicros int64) bool {
	threshold := b.AlertThreshold
	if threshold <= 0 || threshold > 1 {
		threshold = 0.8
	}
	if b.TokenLimit > 0 && float64(tokens) >= float64(b.TokenLimit)*threshold {
		return true
	}
	if b.CostMicrosLimit > 0 && float64(costMicros) >= float64(b.CostMicrosLimit)*threshold {
		return true
	}
	return false
}

// Allowed reports whether a new call may proceed. Hard-stop budgets block at
// the limit; soft budgets report warning/exhaustion to the caller without
// silently exceeding a hard stop.
func (b Budget) Allowed(tokens, costMicros int64) bool {
	if !b.HardStop {
		return true
	}
	return !b.Exceeded(tokens, costMicros)
}

// NormalizeModelID returns a trimmed lowercase model id for price/cache lookup.
func NormalizeModelID(model string) string {
	return strings.ToLower(strings.TrimSpace(model))
}
