package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPresets(t *testing.T) {
	presets := Presets()
	if len(presets) < 12 {
		t.Fatalf("presets = %d, want at least 12", len(presets))
	}
	seen := map[string]bool{}
	for _, preset := range presets {
		if preset.ID == "" || preset.Name == "" {
			t.Fatalf("invalid preset: %+v", preset)
		}
		if seen[preset.ID] {
			t.Fatalf("duplicate preset id %q", preset.ID)
		}
		seen[preset.ID] = true
		switch preset.Protocol {
		case ProtocolOpenAICompatible, ProtocolAnthropic, ProtocolGemini, ProtocolAzureOpenAI:
		default:
			t.Fatalf("preset %q has unsupported protocol %q", preset.ID, preset.Protocol)
		}
	}
	if p, ok := PresetByID("openai"); !ok || p.Protocol != ProtocolOpenAICompatible || p.BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("openai preset = %+v, ok=%v", p, ok)
	}
	if p, ok := PresetByID("ollama"); !ok || !p.Local || p.BaseURL != "http://localhost:11434/v1" {
		t.Fatalf("ollama preset = %+v, ok=%v", p, ok)
	}
	if _, ok := PresetByID("missing"); ok {
		t.Fatal("missing preset resolved")
	}
	presets[0].Name = "mutated"
	if Presets()[0].Name == "mutated" {
		t.Fatal("Presets must return a copy")
	}
}

func TestConnectionValidate(t *testing.T) {
	valid := Connection{Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.example.com/v1", Model: "m"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid connection rejected: %v", err)
	}
	if err := (Connection{Protocol: ProtocolOpenAICompatible, BaseURL: "http://localhost:1234/v1", Model: "m"}).Validate(); err != nil {
		t.Fatalf("local http connection rejected: %v", err)
	}
	cases := []Connection{
		{Protocol: "unknown", BaseURL: "https://api.example.com", Model: "m"},
		{Protocol: ProtocolOpenAICompatible, BaseURL: "http://api.example.com/v1", Model: "m"},
		{Protocol: ProtocolOpenAICompatible, BaseURL: "https://user:pass@api.example.com/v1", Model: "m"},
		{Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.example.com/v1?x=1", Model: "m"},
		{Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.example.com/v1", Model: ""},
		{Protocol: ProtocolAnthropic, BaseURL: "", Model: "m"},
	}
	for i, tc := range cases {
		if err := tc.Validate(); err == nil {
			t.Errorf("case %d expected validation error: %+v", i, tc)
		}
	}
}

func TestCompleteOpenAICompatible(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"id":"req_1","model":"gpt-test",
			"choices":[{"message":{"content":"hello"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":10},"completion_tokens_details":{"reasoning_tokens":5}}
		}`)
	}))
	defer server.Close()

	conn := Connection{Protocol: ProtocolOpenAICompatible, BaseURL: server.URL + "/v1", APIKey: "sk-test-secret", Model: "gpt-test"}
	resp, err := Complete(context.Background(), conn, Request{System: "be concise", Messages: []Message{{Role: "user", Content: "hi"}}, MaxTokens: 64})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/chat/completions" || gotAuth != "Bearer sk-test-secret" {
		t.Fatalf("path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["model"] != "gpt-test" || gotBody["max_tokens"] != float64(64) {
		t.Fatalf("body=%v", gotBody)
	}
	msgs, _ := gotBody["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("messages=%v", gotBody["messages"])
	}
	if resp.Text != "hello" || resp.Model != "gpt-test" || resp.FinishReason != "stop" || resp.ProviderRequest != "req_1" {
		t.Fatalf("response=%+v", resp)
	}
	if resp.Usage.InputTokens != 100 || resp.Usage.OutputTokens != 20 || resp.Usage.CachedInputTokens != 10 || resp.Usage.ReasoningTokens != 5 {
		t.Fatalf("usage=%+v", resp.Usage)
	}
}

func TestCompleteAzureOpenAI(t *testing.T) {
	var gotPath, gotAPIKey string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotAPIKey = r.Header.Get("api-key")
		_, _ = io.WriteString(w, `{"id":"req_az","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`)
	}))
	defer server.Close()
	conn := Connection{Protocol: ProtocolAzureOpenAI, BaseURL: server.URL, APIKey: "azure-key", Model: "my-deployment"}
	resp, err := Complete(context.Background(), conn, Request{Messages: []Message{{Role: "user", Content: "hi"}}})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/openai/deployments/my-deployment/chat/completions?api-version=2024-10-21" || gotAPIKey != "azure-key" {
		t.Fatalf("path=%q api-key=%q", gotPath, gotAPIKey)
	}
	if resp.Text != "ok" {
		t.Fatalf("response=%+v", resp)
	}
}

func TestCompleteAnthropic(t *testing.T) {
	var gotPath, gotAPIKey, gotVersion string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAPIKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = io.WriteString(w, `{"id":"msg_1","model":"claude-test","content":[{"type":"text","text":"hello "},{"type":"text","text":"world"}],"stop_reason":"end_turn","usage":{"input_tokens":50,"output_tokens":12,"cache_read_input_tokens":7}}`)
	}))
	defer server.Close()
	conn := Connection{Protocol: ProtocolAnthropic, BaseURL: server.URL + "/v1", APIKey: "ant-key", Model: "claude-test"}
	resp, err := Complete(context.Background(), conn, Request{System: "sys", Messages: []Message{{Role: "user", Content: "hi"}}})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/messages" || gotAPIKey != "ant-key" || gotVersion != anthropicVersion {
		t.Fatalf("path=%q key=%q version=%q", gotPath, gotAPIKey, gotVersion)
	}
	if gotBody["system"] != "sys" {
		t.Fatalf("body=%v", gotBody)
	}
	if resp.Text != "hello world" || resp.Usage.InputTokens != 57 || resp.Usage.OutputTokens != 12 || resp.Usage.CachedInputTokens != 7 {
		t.Fatalf("response=%+v", resp)
	}
}

func TestCompleteGemini(t *testing.T) {
	var gotPath, gotAPIKey string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAPIKey = r.Header.Get("x-goog-api-key")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"gemini ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":30,"candidatesTokenCount":4,"thoughtsTokenCount":2,"cachedContentTokenCount":3}}`)
	}))
	defer server.Close()
	conn := Connection{Protocol: ProtocolGemini, BaseURL: server.URL + "/v1beta", APIKey: "gem-key", Model: "gemini-test"}
	resp, err := Complete(context.Background(), conn, Request{System: "sys", Messages: []Message{{Role: "user", Content: "hi"}, {Role: "assistant", Content: "hey"}}})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1beta/models/gemini-test:generateContent" || gotAPIKey != "gem-key" {
		t.Fatalf("path=%q key=%q", gotPath, gotAPIKey)
	}
	if gotBody["systemInstruction"] == nil || gotBody["contents"] == nil {
		t.Fatalf("body=%v", gotBody)
	}
	if resp.Text != "gemini ok" || resp.Usage.InputTokens != 30 || resp.Usage.OutputTokens != 6 || resp.Usage.ReasoningTokens != 2 || resp.Usage.CachedInputTokens != 3 {
		t.Fatalf("response=%+v", resp)
	}
}

func TestProviderErrorRedactionAndResponseLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"message":"invalid key super-secret-key-123"}}`)
	}))
	defer server.Close()
	conn := Connection{Protocol: ProtocolOpenAICompatible, BaseURL: server.URL, APIKey: "super-secret-key-123", Model: "m"}
	_, err := Complete(context.Background(), conn, Request{Messages: []Message{{Role: "user", Content: "hi"}}})
	if err == nil {
		t.Fatal("expected provider error")
	}
	if strings.Contains(err.Error(), "super-secret-key-123") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error leaked key or missing redaction: %v", err)
	}

	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+2))
	}))
	defer huge.Close()
	_, err = Complete(context.Background(), Connection{Protocol: ProtocolOpenAICompatible, BaseURL: huge.URL, Model: "m"}, Request{Messages: []Message{{Role: "user", Content: "hi"}}})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized response error, got %v", err)
	}

	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"choices":[]}`)
	}))
	defer empty.Close()
	_, err = Complete(context.Background(), Connection{Protocol: ProtocolOpenAICompatible, BaseURL: empty.URL, Model: "m"}, Request{Messages: []Message{{Role: "user", Content: "hi"}}})
	if err == nil || !strings.Contains(err.Error(), "no choices") {
		t.Fatalf("expected no-choices error, got %v", err)
	}
}

func TestCostMicrosAndBudgets(t *testing.T) {
	pricing := Pricing{Known: true, InputUSDPerMillion: 2, OutputUSDPerMillion: 10}
	cost, known := CostMicros(Usage{InputTokens: 1_000_000, OutputTokens: 500_000}, pricing)
	if !known || cost != 7_000_000 {
		t.Fatalf("cost=%d known=%v, want 7000000 true", cost, known)
	}
	// Cached tokens use the cached rate; uncached input uses the input rate.
	cached, known := CostMicros(Usage{InputTokens: 1_000_000, CachedInputTokens: 400_000, OutputTokens: 0}, Pricing{
		Known: true, InputUSDPerMillion: 2, OutputUSDPerMillion: 10, CachedInputUSDPerMillion: 0.5,
	})
	if !known || cached != int64(600_000*2+400_000*0.5) {
		t.Fatalf("cached cost=%d known=%v", cached, known)
	}
	if _, known := CostMicros(Usage{InputTokens: 1}, Pricing{}); known {
		t.Fatal("unknown pricing must report known=false")
	}

	budget := Budget{TokenLimit: 1000, CostMicrosLimit: 5000, AlertThreshold: 0.8, HardStop: true}
	if !budget.Allowed(0, 0) || budget.Warning(0, 0) {
		t.Fatal("empty budget state wrong")
	}
	if !budget.Warning(800, 0) {
		t.Fatal("80% token usage should warn")
	}
	if !budget.Exceeded(1000, 0) || budget.Allowed(1000, 0) {
		t.Fatal("hard stop should block at token limit")
	}
	if !budget.Exceeded(0, 5000) || !budget.Exceeded(2000, 0) {
		t.Fatal("either dimension can exceed")
	}
	soft := Budget{TokenLimit: 100, HardStop: false}
	if !soft.Allowed(1000, 0) {
		t.Fatal("soft budget should not hard-block")
	}
}

func TestScopePolicyDefaultsOff(t *testing.T) {
	var zero ScopePolicy
	if zero.Allowed("project-1", UseCaseTriageExplanation) {
		t.Fatal("zero policy must deny everything")
	}
	policy := ScopePolicy{
		OrgEnabled: true,
		ProjectIDs: map[string]bool{"p1": true},
		UseCases:   map[UseCase]bool{UseCaseTriageExplanation: true, UseCasePRDraft: true},
	}
	if !policy.Allowed("p1", UseCaseTriageExplanation) {
		t.Fatal("expected allowed project/use case")
	}
	if policy.Allowed("p2", UseCaseTriageExplanation) {
		t.Fatal("unlisted project must be denied")
	}
	if policy.Allowed("p1", UseCaseIntelAnalysis) {
		t.Fatal("disabled use case must be denied")
	}
	all := ScopePolicy{OrgEnabled: true, AllProjects: true, UseCases: map[UseCase]bool{UseCaseIntelAnalysis: true}}
	if !all.Allowed("anything", UseCaseIntelAnalysis) {
		t.Fatal("all-projects policy should allow listed use case")
	}
	if len(UseCases()) != 7 {
		t.Fatalf("use cases = %d, want 7", len(UseCases()))
	}
}

func TestListModelsProtocolsAndRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer secret-key") {
			_, _ = io.WriteString(w, `{"data":[{"id":"gpt-4.1-mini"},{"id":"gpt-4.1"},{"id":"gpt-4.1-mini"}]}`)
			return
		}
		if r.URL.Path == "/gem/models" && r.Header.Get("x-goog-api-key") == "gem-secret" {
			_, _ = io.WriteString(w, `{"models":[{"name":"models/gemini-2.5-flash"}]}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid key secret-key"}`)
	}))
	defer srv.Close()

	models, err := ListModels(context.Background(), Connection{Protocol: ProtocolOpenAICompatible, BaseURL: srv.URL + "/v1", APIKey: "secret-key", Model: "gpt-4.1-mini"})
	if err != nil || len(models) != 2 || models[0] != "gpt-4.1" {
		t.Fatalf("openai models = %v, err=%v", models, err)
	}
	gemModels, err := ListModels(context.Background(), Connection{Protocol: ProtocolGemini, BaseURL: srv.URL + "/gem", APIKey: "gem-secret", Model: "gemini-2.5-flash"})
	if err != nil || len(gemModels) != 1 || gemModels[0] != "gemini-2.5-flash" {
		t.Fatalf("gemini models = %v, err=%v", gemModels, err)
	}
	_, err = ListModels(context.Background(), Connection{Protocol: ProtocolOpenAICompatible, BaseURL: srv.URL + "/fail", APIKey: "secret-key", Model: "m"})
	if err == nil || strings.Contains(err.Error(), "secret-key") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("expected redacted error, got %v", err)
	}
}
