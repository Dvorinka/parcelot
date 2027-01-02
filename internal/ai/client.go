package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	defaultMaxTokens  = 1024
	defaultTimeout    = 60 * time.Second
	maxResponseBytes  = 4 << 20 // 4 MiB
	maxErrorBodyBytes = 8 << 10
	anthropicVersion  = "2023-06-01"
	defaultAzureAPI   = "2024-10-21"
)

// Usage is normalized token accounting returned by a provider.
type Usage struct {
	InputTokens       int64 `json:"input_tokens"`
	OutputTokens      int64 `json:"output_tokens"`
	CachedInputTokens int64 `json:"cached_input_tokens"`
	ReasoningTokens   int64 `json:"reasoning_tokens"`
}

// TotalTokens returns input + output tokens (cached/reasoning are subsets).
func (u Usage) TotalTokens() int64 {
	return u.InputTokens + u.OutputTokens
}

// Message is one chat turn.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Request is a normalized chat completion request.
type Request struct {
	Model       string
	System      string
	Messages    []Message
	MaxTokens   int
	Temperature *float64
}

// Response is a normalized completion response.
type Response struct {
	Text            string
	Model           string
	FinishReason    string
	ProviderRequest string
	Usage           Usage
}

// Complete calls the configured provider adapter. This is the only function
// that performs outbound AI provider calls.
func Complete(ctx context.Context, conn Connection, req Request) (Response, error) {
	if err := conn.Validate(); err != nil {
		return Response{}, err
	}
	if strings.TrimSpace(req.Model) == "" {
		req.Model = conn.Model
	}
	if req.MaxTokens <= 0 {
		req.MaxTokens = defaultMaxTokens
	}
	if err := CheckOffline(conn.BaseURL); err != nil {
		return Response{}, err
	}
	client := &http.Client{Timeout: defaultTimeout, Transport: &http.Transport{DialContext: providerDial, DisableKeepAlives: true, MaxResponseHeaderBytes: 65536}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if conn.Timeout > 0 {
		client.Timeout = conn.Timeout
	}
	switch conn.Protocol {
	case ProtocolOpenAICompatible:
		return completeOpenAI(ctx, client, conn, req, strings.TrimRight(conn.BaseURL, "/")+"/chat/completions", false)
	case ProtocolAzureOpenAI:
		endpoint := strings.TrimRight(conn.BaseURL, "/") + "/openai/deployments/" + url.PathEscape(req.Model) +
			"/chat/completions?api-version=" + url.QueryEscape(defaultString(conn.APIVersion, defaultAzureAPI))
		return completeOpenAI(ctx, client, conn, req, endpoint, true)
	case ProtocolAnthropic:
		return completeAnthropic(ctx, client, conn, req)
	case ProtocolGemini:
		return completeGemini(ctx, client, conn, req)
	default:
		return Response{}, fmt.Errorf("unsupported AI protocol %q", conn.Protocol)
	}
}

// ListModels queries a configured provider for available model identifiers
// while enforcing CheckOffline, providerDial, redirect refusal, size bounds,
// and API-key redaction. Azure OpenAI returns the configured deployment name.
func ListModels(ctx context.Context, conn Connection) ([]string, error) {
	if err := conn.Validate(); err != nil {
		return nil, err
	}
	if err := CheckOffline(conn.BaseURL); err != nil {
		return nil, err
	}
	if conn.Protocol == ProtocolAzureOpenAI {
		if strings.TrimSpace(conn.Model) == "" {
			return []string{}, nil
		}
		return []string{strings.TrimSpace(conn.Model)}, nil
	}
	base := strings.TrimRight(conn.BaseURL, "/")
	endpoint := base + "/models"
	headers := map[string]string{"Accept": "application/json"}
	switch conn.Protocol {
	case ProtocolOpenAICompatible:
		if conn.APIKey != "" {
			headers["Authorization"] = "Bearer " + conn.APIKey
		}
	case ProtocolAnthropic:
		headers["x-api-key"] = conn.APIKey
		headers["anthropic-version"] = anthropicVersion
	case ProtocolGemini:
		headers["x-goog-api-key"] = conn.APIKey
	default:
		return nil, fmt.Errorf("unsupported AI protocol %q", conn.Protocol)
	}
	client := &http.Client{
		Timeout:       defaultTimeout,
		Transport:     &http.Transport{DialContext: providerDial, DisableKeepAlives: true, MaxResponseHeaderBytes: 65536},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if conn.Timeout > 0 {
		client.Timeout = conn.Timeout
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build model list request: %w", err)
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("AI model list failed: %w", redactError(err, conn.APIKey))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read AI model list response: %w", redactError(err, conn.APIKey))
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("AI model list response exceeds %d bytes", maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AI provider returned status %d: %s", resp.StatusCode, sanitizedProviderError(data, conn.APIKey))
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("decode AI model list: %w", err)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(payload.Data)+len(payload.Models))
	add := func(id string) {
		id = strings.TrimSpace(strings.TrimPrefix(id, "models/"))
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, item := range payload.Data {
		add(item.ID)
	}
	for _, item := range payload.Models {
		add(item.Name)
	}
	sort.Strings(out)
	return out, nil
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, payload any, apiKey string) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("encode AI request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("build AI request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	for key, value := range headers {
		httpReq.Header.Set(key, value)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, nil, fmt.Errorf("AI provider request failed: %w", redactError(err, apiKey))
	}
	defer func() { _ = resp.Body.Close() }()
	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return 0, nil, fmt.Errorf("read AI provider response: %w", redactError(err, apiKey))
	}
	if len(data) > maxResponseBytes {
		return resp.StatusCode, nil, fmt.Errorf("AI provider response exceeds %d bytes", maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, data, fmt.Errorf("AI provider returned status %d: %s", resp.StatusCode, sanitizedProviderError(data, apiKey))
	}
	return resp.StatusCode, data, nil
}

func sanitizedProviderError(data []byte, apiKey string) string {
	if len(data) > maxErrorBodyBytes {
		data = data[:maxErrorBodyBytes]
	}
	var payload struct {
		Error   any    `json:"error"`
		Message string `json:"message"`
	}
	msg := ""
	if json.Unmarshal(data, &payload) == nil {
		switch typed := payload.Error.(type) {
		case string:
			msg = typed
		case map[string]any:
			if value, ok := typed["message"].(string); ok {
				msg = value
			}
		}
		if msg == "" {
			msg = payload.Message
		}
	}
	if msg == "" {
		msg = strings.TrimSpace(string(data))
	}
	if apiKey != "" {
		msg = strings.ReplaceAll(msg, apiKey, "[redacted]")
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return strings.TrimSpace(msg)
}

func redactError(err error, apiKey string) error {
	if err == nil || apiKey == "" {
		return err
	}
	message := err.Error()
	if !strings.Contains(message, apiKey) {
		return err
	}
	return fmt.Errorf("%s", strings.ReplaceAll(message, apiKey, "[redacted]"))
}

func completeOpenAI(ctx context.Context, client *http.Client, conn Connection, req Request, endpoint string, azure bool) (Response, error) {
	messages := make([]map[string]string, 0, len(req.Messages)+1)
	if strings.TrimSpace(req.System) != "" {
		messages = append(messages, map[string]string{"role": "system", "content": req.System})
	}
	for _, m := range req.Messages {
		messages = append(messages, map[string]string{"role": m.Role, "content": m.Content})
	}
	payload := map[string]any{
		"model":      req.Model,
		"messages":   messages,
		"max_tokens": req.MaxTokens,
	}
	if req.Temperature != nil {
		payload["temperature"] = *req.Temperature
	}
	headers := map[string]string{}
	if azure {
		headers["api-key"] = conn.APIKey
	} else if conn.APIKey != "" {
		headers["Authorization"] = "Bearer " + conn.APIKey
	}
	_, data, err := postJSON(ctx, client, endpoint, headers, payload, conn.APIKey)
	if err != nil {
		return Response{}, err
	}
	var document struct {
		ID      string `json:"id"`
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
			CompletionTokensDetails struct {
				ReasoningTokens int64 `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return Response{}, fmt.Errorf("decode AI provider response: %w", err)
	}
	if len(document.Choices) == 0 {
		return Response{}, fmt.Errorf("AI provider response contained no choices")
	}
	model := document.Model
	if model == "" {
		model = req.Model
	}
	usage := Usage{
		InputTokens:       document.Usage.PromptTokens,
		OutputTokens:      document.Usage.CompletionTokens,
		CachedInputTokens: document.Usage.PromptTokensDetails.CachedTokens,
		ReasoningTokens:   document.Usage.CompletionTokensDetails.ReasoningTokens,
	}
	return Response{
		Text:            document.Choices[0].Message.Content,
		Model:           model,
		FinishReason:    document.Choices[0].FinishReason,
		ProviderRequest: document.ID,
		Usage:           usage,
	}, nil
}

func completeAnthropic(ctx context.Context, client *http.Client, conn Connection, req Request) (Response, error) {
	messages := make([]map[string]string, 0, len(req.Messages))
	for _, m := range req.Messages {
		role := m.Role
		if role == "system" {
			role = "user"
		}
		messages = append(messages, map[string]string{"role": role, "content": m.Content})
	}
	payload := map[string]any{
		"model":      req.Model,
		"max_tokens": req.MaxTokens,
		"messages":   messages,
	}
	if strings.TrimSpace(req.System) != "" {
		payload["system"] = req.System
	}
	if req.Temperature != nil {
		payload["temperature"] = *req.Temperature
	}
	headers := map[string]string{
		"x-api-key":         conn.APIKey,
		"anthropic-version": anthropicVersion,
	}
	_, data, err := postJSON(ctx, client, strings.TrimRight(conn.BaseURL, "/")+"/messages", headers, payload, conn.APIKey)
	if err != nil {
		return Response{}, err
	}
	var document struct {
		ID      string `json:"id"`
		Model   string `json:"model"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens              int64 `json:"input_tokens"`
			OutputTokens             int64 `json:"output_tokens"`
			CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
			CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return Response{}, fmt.Errorf("decode Claude response: %w", err)
	}
	var text strings.Builder
	for _, block := range document.Content {
		if block.Type == "" || block.Type == "text" {
			text.WriteString(block.Text)
		}
	}
	if text.Len() == 0 && len(document.Content) == 0 {
		return Response{}, fmt.Errorf("AI provider response contained no content")
	}
	model := document.Model
	if model == "" {
		model = req.Model
	}
	return Response{
		Text:            text.String(),
		Model:           model,
		FinishReason:    document.StopReason,
		ProviderRequest: document.ID,
		Usage: Usage{
			InputTokens:       document.Usage.InputTokens + document.Usage.CacheReadInputTokens + document.Usage.CacheCreationInputTokens,
			OutputTokens:      document.Usage.OutputTokens,
			CachedInputTokens: document.Usage.CacheReadInputTokens,
		},
	}, nil
}

func completeGemini(ctx context.Context, client *http.Client, conn Connection, req Request) (Response, error) {
	contents := make([]map[string]any, 0, len(req.Messages))
	for _, m := range req.Messages {
		role := "user"
		if m.Role == "assistant" || m.Role == "model" {
			role = "model"
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		})
	}
	payload := map[string]any{
		"contents": contents,
		"generationConfig": map[string]any{
			"maxOutputTokens": req.MaxTokens,
		},
	}
	if strings.TrimSpace(req.System) != "" {
		payload["systemInstruction"] = map[string]any{
			"parts": []map[string]string{{"text": req.System}},
		}
	}
	if req.Temperature != nil {
		payload["generationConfig"].(map[string]any)["temperature"] = *req.Temperature
	}
	endpoint := strings.TrimRight(conn.BaseURL, "/") + "/models/" + url.PathEscape(req.Model) + ":generateContent"
	headers := map[string]string{"x-goog-api-key": conn.APIKey}
	_, data, err := postJSON(ctx, client, endpoint, headers, payload, conn.APIKey)
	if err != nil {
		return Response{}, err
	}
	var document struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount        int64 `json:"promptTokenCount"`
			CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
			ThoughtsTokenCount      int64 `json:"thoughtsTokenCount"`
			CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return Response{}, fmt.Errorf("decode Gemini response: %w", err)
	}
	if len(document.Candidates) == 0 {
		return Response{}, fmt.Errorf("AI provider response contained no candidates")
	}
	var text strings.Builder
	for _, part := range document.Candidates[0].Content.Parts {
		text.WriteString(part.Text)
	}
	return Response{
		Text:         text.String(),
		Model:        req.Model,
		FinishReason: document.Candidates[0].FinishReason,
		Usage: Usage{
			InputTokens:       document.UsageMetadata.PromptTokenCount,
			OutputTokens:      document.UsageMetadata.CandidatesTokenCount + document.UsageMetadata.ThoughtsTokenCount,
			CachedInputTokens: document.UsageMetadata.CachedContentTokenCount,
			ReasoningTokens:   document.UsageMetadata.ThoughtsTokenCount,
		},
	}, nil
}
