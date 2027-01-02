package api

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/ai"
	"github.com/dvorinka/parcelot/internal/store"
)

const aiProviderNameMax = 120

type createAIProviderInput struct {
	Name       string  `json:"name"`
	Preset     string  `json:"preset"`
	Protocol   string  `json:"protocol"`
	BaseURL    string  `json:"base_url"`
	APIKey     *string `json:"api_key"`
	Model      string  `json:"model"`
	APIVersion string  `json:"api_version"`
	Enabled    *bool   `json:"enabled"`
}

type updateAIProviderInput struct {
	Name       *string `json:"name"`
	Preset     *string `json:"preset"`
	Protocol   *string `json:"protocol"`
	BaseURL    *string `json:"base_url"`
	APIKey     *string `json:"api_key"`
	Model      *string `json:"model"`
	APIVersion *string `json:"api_version"`
	Enabled    *bool   `json:"enabled"`
}

type aiPolicyInput struct {
	UseCaseLimits          map[string]store.AILimits `json:"use_case_limits"`
	Enabled                bool                      `json:"enabled"`
	AllProjects            bool                      `json:"all_projects"`
	UseCases               []string                  `json:"use_cases"`
	ModelOverrides         map[string]string         `json:"model_overrides"`
	DailyTokenLimit        int64                     `json:"daily_token_limit"`
	MonthlyTokenLimit      int64                     `json:"monthly_token_limit"`
	DailyCostMicrosLimit   int64                     `json:"daily_cost_micros_limit"`
	MonthlyCostMicrosLimit int64                     `json:"monthly_cost_micros_limit"`
	HardStop               *bool                     `json:"hard_stop"`
	AlertThreshold         *float64                  `json:"alert_threshold"`
}

func (s *Server) listAIProviderPresets(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"presets": ai.Presets()})
}

func (s *Server) listAIProviders(c *gin.Context) {
	user, _ := currentUser(c)
	providers, err := s.Store.ListAIProviders(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"providers": providers})
}

func (s *Server) createAIProvider(c *gin.Context) {
	user, _ := currentUser(c)
	var input createAIProviderInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || utf8.RuneCountInString(name) > aiProviderNameMax {
		fail(c, http.StatusBadRequest, "invalid_name", "provider name must be 1-120 characters")
		return
	}
	presetID := strings.TrimSpace(input.Preset)
	protocol := strings.TrimSpace(input.Protocol)
	baseURL := strings.TrimSpace(input.BaseURL)
	if presetID != "" {
		preset, ok := ai.PresetByID(presetID)
		if !ok {
			fail(c, http.StatusBadRequest, "invalid_preset", "unknown AI provider preset")
			return
		}
		if protocol == "" {
			protocol = string(preset.Protocol)
		}
		if baseURL == "" {
			baseURL = preset.BaseURL
		}
	}
	model := strings.TrimSpace(input.Model)
	conn := ai.Connection{Protocol: ai.Protocol(protocol), BaseURL: baseURL, Model: model}
	if err := conn.Validate(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_provider", err.Error())
		return
	}
	if s.Cipher == nil {
		fail(c, http.StatusServiceUnavailable, "secret_store_unavailable", "secret store is not configured")
		return
	}
	var ciphertext, nonce []byte
	if input.APIKey != nil && *input.APIKey != "" {
		key := strings.TrimSpace(*input.APIKey)
		if key == "" || strings.ContainsAny(key, "\r\n\x00") || len(key) > 4096 {
			fail(c, http.StatusBadRequest, "invalid_api_key", "api_key must be a non-empty single-line value")
			return
		}
		var err error
		ciphertext, nonce, err = s.Cipher.Encrypt(key)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	status := "untested"
	if !enabled {
		status = "disabled"
	}
	provider, err := s.Store.CreateAIProvider(c.Request.Context(), store.AIProvider{
		OrgID: user.OrgID, Name: name, Preset: presetID, Protocol: protocol,
		BaseURL: strings.TrimRight(baseURL, "/"), Model: model,
		APIVersion: strings.TrimSpace(input.APIVersion), Enabled: enabled, Status: status,
		CreatedBy: &user.ID, APIKeyCiphertext: ciphertext, APIKeyNonce: nonce,
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "provider_exists", "an AI provider with this name already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "ai.provider_created", provider.ID.String(),
		map[string]any{"name": provider.Name, "preset": provider.Preset, "protocol": provider.Protocol, "model": provider.Model, "has_api_key": provider.HasAPIKey})
	c.JSON(http.StatusCreated, gin.H{"provider": provider})
}

func (s *Server) updateAIProvider(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "provider id must be a uuid")
		return
	}
	var input updateAIProviderInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	existing, err := s.Store.AIProviderByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "AI provider not found")
			return
		}
		s.internalError(c, err)
		return
	}
	updated := existing
	configChanged := false
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" || utf8.RuneCountInString(name) > aiProviderNameMax {
			fail(c, http.StatusBadRequest, "invalid_name", "provider name must be 1-120 characters")
			return
		}
		updated.Name = name
	}
	if input.Preset != nil || input.Protocol != nil || input.BaseURL != nil {
		presetID := updated.Preset
		if input.Preset != nil {
			presetID = strings.TrimSpace(*input.Preset)
		}
		protocol := updated.Protocol
		baseURL := updated.BaseURL
		if input.Preset != nil && presetID != "" {
			preset, ok := ai.PresetByID(presetID)
			if !ok {
				fail(c, http.StatusBadRequest, "invalid_preset", "unknown AI provider preset")
				return
			}
			if input.Protocol == nil {
				protocol = string(preset.Protocol)
			}
			if input.BaseURL == nil && preset.BaseURL != "" {
				baseURL = preset.BaseURL
			}
		}
		if input.Protocol != nil {
			protocol = strings.TrimSpace(*input.Protocol)
		}
		if input.BaseURL != nil {
			baseURL = strings.TrimSpace(*input.BaseURL)
		}
		if presetID != updated.Preset || protocol != updated.Protocol || baseURL != updated.BaseURL {
			configChanged = true
		}
		updated.Preset = presetID
		updated.Protocol = protocol
		updated.BaseURL = strings.TrimRight(baseURL, "/")
	}
	if input.Model != nil {
		if strings.TrimSpace(*input.Model) != updated.Model {
			configChanged = true
		}
		updated.Model = strings.TrimSpace(*input.Model)
	}
	if input.APIVersion != nil {
		updated.APIVersion = strings.TrimSpace(*input.APIVersion)
	}
	if input.Enabled != nil {
		if *input.Enabled != updated.Enabled {
			configChanged = true
		}
		updated.Enabled = *input.Enabled
	}
	if existing.HasAPIKey && input.APIKey == nil && (updated.BaseURL != existing.BaseURL || updated.Protocol != existing.Protocol) {
		fail(c, http.StatusBadRequest, "key_required", "Clear or replace the stored key when changing the endpoint or protocol")
		return
	}
	if input.APIKey != nil {
		if s.Cipher == nil && *input.APIKey != "" {
			fail(c, http.StatusServiceUnavailable, "secret_store_unavailable", "secret store is not configured")
			return
		}
		if *input.APIKey == "" {
			updated.APIKeyCiphertext = nil
			updated.APIKeyNonce = nil
		} else {
			key := strings.TrimSpace(*input.APIKey)
			if key == "" || strings.ContainsAny(key, "\r\n\x00") || len(key) > 4096 {
				fail(c, http.StatusBadRequest, "invalid_api_key", "api_key must be a non-empty single-line value")
				return
			}
			ciphertext, nonce, err := s.Cipher.Encrypt(key)
			if err != nil {
				s.internalError(c, err)
				return
			}
			updated.APIKeyCiphertext = ciphertext
			updated.APIKeyNonce = nonce
		}
		configChanged = true
	}
	conn := ai.Connection{Protocol: ai.Protocol(updated.Protocol), BaseURL: updated.BaseURL, Model: updated.Model}
	if err := conn.Validate(); err != nil {
		fail(c, http.StatusBadRequest, "invalid_provider", err.Error())
		return
	}
	if !updated.Enabled {
		updated.Status = "disabled"
	} else if configChanged || updated.Status == "disabled" {
		updated.Status = "untested"
		updated.LastError = ""
	}
	provider, err := s.Store.UpdateAIProvider(c.Request.Context(), updated)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "AI provider not found")
			return
		}
		if errors.Is(err, store.ErrExists) {
			fail(c, http.StatusConflict, "provider_exists", "an AI provider with this name already exists")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "ai.provider_updated", provider.ID.String(),
		map[string]any{"name": provider.Name, "enabled": provider.Enabled, "model": provider.Model, "has_api_key": provider.HasAPIKey})
	c.JSON(http.StatusOK, gin.H{"provider": provider})
}

func (s *Server) deleteAIProvider(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "provider id must be a uuid")
		return
	}
	if err := s.Store.DeleteAIProvider(c.Request.Context(), user.OrgID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "AI provider not found")
			return
		}
		s.internalError(c, err)
		return
	}
	s.Store.Audit(c.Request.Context(), user.OrgID, &user.ID, "ai.provider_deleted", id.String())
	c.Status(http.StatusNoContent)
}

func (s *Server) testAIProvider(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "provider id must be a uuid")
		return
	}
	provider, err := s.Store.AIProviderByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "AI provider not found")
			return
		}
		s.internalError(c, err)
		return
	}
	usage, callErr := s.callAI(c.Request.Context(), provider, nil, "connection_test", ai.Request{
		Model: provider.Model, System: "You are a Parcelot AI provider connection test. Reply with OK.",
		Messages: []ai.Message{{Role: "user", Content: "Reply with OK."}}, MaxTokens: 8,
	}, nil)
	if callErr != nil && usage.Status != "error" {
		s.aiError(c, callErr)
		return
	}
	updated, err := s.Store.AIProviderByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "ai.provider_tested", id.String(), map[string]any{"status": usage.Status, "model": provider.Model, "latency_ms": usage.LatencyMS})
	result := gin.H{"model": provider.Model, "latency_ms": usage.LatencyMS, "usage": usage}
	if callErr != nil {
		result["error"] = usage.Error
	}
	c.JSON(http.StatusOK, gin.H{"ok": callErr == nil, "provider": updated, "result": result})
}

func defaultAIPolicyView(orgID uuid.UUID, projectID *uuid.UUID) store.AIPolicy {
	return store.AIPolicy{
		OrgID: orgID, ProjectID: projectID, Enabled: false, AllProjects: false,
		UseCases: []string{}, ModelOverrides: json.RawMessage("{}"),
		HardStop: true, AlertThreshold: 0.8,
	}
}

func (s *Server) policyView(c *gin.Context, orgID uuid.UUID, projectID *uuid.UUID) {
	policy, err := s.Store.AIPolicyByScope(c.Request.Context(), orgID, projectID)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusOK, gin.H{"policy": defaultAIPolicyView(orgID, projectID)})
		return
	}
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (s *Server) getAIPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	s.policyView(c, user.OrgID, nil)
}

func (s *Server) getProjectAIPolicy(c *gin.Context) {
	user, _ := currentUser(c)
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	s.policyView(c, user.OrgID, &projectID)
}

func parseAIPolicyInput(c *gin.Context, projectScope bool) (aiPolicyInput, bool) {
	var input aiPolicyInput
	if err := c.ShouldBindJSON(&input); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return input, false
	}
	allowed := map[string]bool{}
	for _, useCase := range ai.UseCases() {
		allowed[string(useCase)] = true
	}
	seen := map[string]bool{}
	useCases := []string{}
	for _, raw := range input.UseCases {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if !allowed[value] {
			fail(c, http.StatusBadRequest, "invalid_use_case", "unknown AI use case: "+value)
			return input, false
		}
		if !seen[value] {
			seen[value] = true
			useCases = append(useCases, value)
		}
	}
	sort.Strings(useCases)
	input.UseCases = useCases
	for key, value := range input.ModelOverrides {
		if !allowed[strings.TrimSpace(key)] {
			fail(c, http.StatusBadRequest, "invalid_use_case", "model override references unknown use case: "+key)
			return input, false
		}
		if strings.TrimSpace(value) == "" || len(value) > 200 || strings.ContainsAny(value, "\r\n\x00") {
			fail(c, http.StatusBadRequest, "invalid_model_override", "model override must be 1-200 single-line characters")
			return input, false
		}
	}
	for key, limit := range input.UseCaseLimits {
		if !allowed[key] || min(limit.DayTokens, limit.MonthTokens, limit.DayCost, limit.MonthCost, limit.RequestTokens, limit.RequestCost) < 0 {
			fail(c, http.StatusBadRequest, "invalid_budget", "Use-case budgets require a supported use case and non-negative limits")
			return input, false
		}
	}
	if projectScope && input.AllProjects {
		fail(c, http.StatusBadRequest, "invalid_scope", "project policy cannot set all_projects")
		return input, false
	}
	for _, limit := range []int64{input.DailyTokenLimit, input.MonthlyTokenLimit, input.DailyCostMicrosLimit, input.MonthlyCostMicrosLimit} {
		if limit < 0 {
			fail(c, http.StatusBadRequest, "invalid_budget", "budget limits must be non-negative")
			return input, false
		}
	}
	if input.AlertThreshold != nil && (*input.AlertThreshold <= 0 || *input.AlertThreshold > 1) {
		fail(c, http.StatusBadRequest, "invalid_alert_threshold", "alert_threshold must be greater than 0 and at most 1")
		return input, false
	}
	return input, true
}

func (s *Server) saveAIPolicy(c *gin.Context, projectID *uuid.UUID, projectScope bool) {
	user, _ := currentUser(c)
	input, ok := parseAIPolicyInput(c, projectScope)
	if !ok {
		return
	}
	hardStop := true
	if input.HardStop != nil {
		hardStop = *input.HardStop
	}
	threshold := 0.8
	if input.AlertThreshold != nil {
		threshold = *input.AlertThreshold
	}
	overrides := input.ModelOverrides
	if overrides == nil {
		overrides = map[string]string{}
	}
	rawOverrides, err := json.Marshal(overrides)
	if err != nil {
		s.internalError(c, err)
		return
	}
	allProjects := input.AllProjects && !projectScope
	policy, err := s.Store.UpsertAIPolicy(c.Request.Context(), store.AIPolicy{
		OrgID: user.OrgID, ProjectID: projectID, Enabled: input.Enabled, AllProjects: allProjects,
		UseCases: input.UseCases, ModelOverrides: rawOverrides, UseCaseLimits: input.UseCaseLimits,
		DailyTokenLimit: input.DailyTokenLimit, MonthlyTokenLimit: input.MonthlyTokenLimit,
		DailyCostMicrosLimit: input.DailyCostMicrosLimit, MonthlyCostMicrosLimit: input.MonthlyCostMicrosLimit,
		HardStop: hardStop, AlertThreshold: threshold, UpdatedBy: &user.ID,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	subject := "org"
	if projectID != nil {
		subject = projectID.String()
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "ai.policy_updated", subject,
		map[string]any{"enabled": policy.Enabled, "all_projects": policy.AllProjects, "use_cases": len(policy.UseCases), "hard_stop": policy.HardStop})
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (s *Server) putAIPolicy(c *gin.Context) {
	s.saveAIPolicy(c, nil, false)
}

func (s *Server) putProjectAIPolicy(c *gin.Context) {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "project id must be a uuid")
		return
	}
	user, _ := currentUser(c)
	if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, projectID); err != nil {
		s.aiError(c, err)
		return
	}
	s.saveAIPolicy(c, &projectID, true)
}

func (s *Server) getAIUsageSummary(c *gin.Context) {
	user, _ := currentUser(c)
	var projectID *uuid.UUID
	if raw := strings.TrimSpace(c.Query("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(c, http.StatusBadRequest, "invalid_project_id", "project_id must be a uuid")
			return
		}
		if _, err := s.Store.ProjectByID(c.Request.Context(), user.OrgID, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				fail(c, http.StatusNotFound, "not_found", "project not found")
				return
			}
			s.internalError(c, err)
			return
		}
		if !s.ensureProjectPermission(c, user, id, "read") {
			return
		}
		projectID = &id
	}
	useCase := strings.TrimSpace(c.Query("use_case"))
	if useCase != "" && useCase != "connection_test" {
		valid := false
		for _, candidate := range ai.UseCases() {
			if string(candidate) == useCase {
				valid = true
				break
			}
		}
		if !valid {
			fail(c, http.StatusBadRequest, "invalid_use_case", "unknown AI use case")
			return
		}
	}
	summary, err := s.Store.AIUsageSummary(c.Request.Context(), user.OrgID, projectID, useCase)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"summary": summary})
}

func (s *Server) discoverAIProviderModels(c *gin.Context) {
	user, _ := currentUser(c)
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		fail(c, http.StatusBadRequest, "invalid_id", "provider id must be a uuid")
		return
	}
	provider, err := s.Store.AIProviderByID(c.Request.Context(), user.OrgID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fail(c, http.StatusNotFound, "not_found", "AI provider not found")
			return
		}
		s.internalError(c, err)
		return
	}
	apiKey := ""
	if provider.HasAPIKey {
		if s.Cipher == nil {
			fail(c, http.StatusServiceUnavailable, "secret_store_unavailable", "secret store unavailable")
			return
		}
		apiKey, err = s.Cipher.Decrypt(provider.APIKeyCiphertext, provider.APIKeyNonce)
		if err != nil {
			s.internalError(c, err)
			return
		}
	}
	models, err := ai.ListModels(c.Request.Context(), ai.Connection{
		Protocol:   ai.Protocol(provider.Protocol),
		BaseURL:    provider.BaseURL,
		APIKey:     apiKey,
		Model:      provider.Model,
		APIVersion: provider.APIVersion,
	})
	if err != nil {
		fail(c, http.StatusBadGateway, "model_discovery_failed", err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"provider_id": provider.ID, "models": models})
}

func (s *Server) getAIPreferences(c *gin.Context) {
	user, _ := currentUser(c)
	prefs, err := s.Store.GetUserAIPreferences(c.Request.Context(), user.OrgID, user.ID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"preferences": prefs})
}

func (s *Server) putAIPreferences(c *gin.Context) {
	user, _ := currentUser(c)
	var req struct {
		AIOptOut       bool   `json:"ai_opt_out"`
		DefaultUseCase string `json:"default_use_case"`
		PreferredModel string `json:"preferred_model"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "invalid AI preferences payload")
		return
	}
	saved, err := s.Store.UpsertUserAIPreferences(c.Request.Context(), store.UserAIPreferences{
		UserID:         user.ID,
		OrgID:          user.OrgID,
		AIOptOut:       req.AIOptOut,
		DefaultUseCase: strings.TrimSpace(req.DefaultUseCase),
		PreferredModel: strings.TrimSpace(req.PreferredModel),
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"preferences": saved})
}

func (s *Server) reconcileAIUsage(c *gin.Context) {
	user, _ := currentUser(c)
	summary, err := s.Store.AIUsageSummary(c.Request.Context(), user.OrgID, nil, "")
	if err != nil {
		s.internalError(c, err)
		return
	}
	estimatedUSD := float64(summary.Totals.CostMicros) / 1_000_000.0
	recordedTokens := summary.Totals.TotalTokens
	var invoiceUSD *float64
	var costDelta *float64
	var variancePct *float64
	if raw := strings.TrimSpace(c.Query("invoice_total_usd")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= 0 && !math.IsNaN(v) && !math.IsInf(v, 0) {
			invoiceUSD = &v
			d := math.Round((v-estimatedUSD)*1_000_000) / 1_000_000
			costDelta = &d
			if estimatedUSD > 0 {
				p := math.Round(((v-estimatedUSD)/estimatedUSD)*10000) / 100
				variancePct = &p
			}
		} else {
			fail(c, http.StatusBadRequest, "invalid_invoice_total", "invoice_total_usd must be a non-negative number")
			return
		}
	}
	var invoiceTokens *int64
	var tokenDelta *int64
	if raw := strings.TrimSpace(c.Query("invoice_tokens")); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 0 {
			invoiceTokens = &v
			d := v - recordedTokens
			tokenDelta = &d
		} else {
			fail(c, http.StatusBadRequest, "invalid_invoice_tokens", "invoice_tokens must be a non-negative integer")
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"recorded_requests":     summary.Totals.Requests,
		"recorded_tokens":       recordedTokens,
		"estimated_cost_usd":    estimatedUSD,
		"cost_unknown_requests": summary.Totals.CostUnknownRequests,
		"invoice_total_usd":     invoiceUSD,
		"cost_delta_usd":        costDelta,
		"variance_percent":      variancePct,
		"invoice_tokens":        invoiceTokens,
		"token_delta":           tokenDelta,
	})
}
