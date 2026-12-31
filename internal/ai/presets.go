// Package ai contains Parcelot's optional AI provider adapters, usage/cost
// accounting, budgets, and scope policy. Nothing in this package runs unless an
// operator explicitly configures a provider and enables a use case.
package ai

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

// Protocol identifies a provider wire format.
type Protocol string

const (
	ProtocolOpenAICompatible Protocol = "openai-compatible"
	ProtocolAnthropic        Protocol = "anthropic"
	ProtocolGemini           Protocol = "gemini"
	ProtocolAzureOpenAI      Protocol = "azure-openai"
)

// Preset is a predefined provider connection template (endpoint and protocol
// only; API keys and models are operator-supplied).
type Preset struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Protocol Protocol `json:"protocol"`
	BaseURL  string   `json:"base_url"`
	Local    bool     `json:"local"`
	DocsURL  string   `json:"docs_url,omitempty"`
	Notes    string   `json:"notes,omitempty"`
}

var presetList = []Preset{
	{ID: "openai", Name: "OpenAI", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.openai.com/v1", DocsURL: "https://platform.openai.com/docs"},
	{ID: "anthropic", Name: "Anthropic", Protocol: ProtocolAnthropic, BaseURL: "https://api.anthropic.com/v1", DocsURL: "https://docs.anthropic.com"},
	{ID: "google-gemini", Name: "Google Gemini", Protocol: ProtocolGemini, BaseURL: "https://generativelanguage.googleapis.com/v1beta", DocsURL: "https://ai.google.dev/docs"},
	{ID: "azure-openai", Name: "Azure OpenAI", Protocol: ProtocolAzureOpenAI, BaseURL: "", Notes: "Use your Azure resource endpoint (azure-openai protocol uses deployment name as model).", DocsURL: "https://learn.microsoft.com/azure/ai-services/openai/"},
	{ID: "mistral", Name: "Mistral", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.mistral.ai/v1", DocsURL: "https://docs.mistral.ai"},
	{ID: "groq", Name: "Groq", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.groq.com/openai/v1", DocsURL: "https://console.groq.com/docs"},
	{ID: "openrouter", Name: "OpenRouter", Protocol: ProtocolOpenAICompatible, BaseURL: "https://openrouter.ai/api/v1", DocsURL: "https://openrouter.ai/docs"},
	{ID: "deepseek", Name: "DeepSeek", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.deepseek.com/v1", DocsURL: "https://api-docs.deepseek.com"},
	{ID: "xai", Name: "xAI", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.x.ai/v1", DocsURL: "https://docs.x.ai"},
	{ID: "together", Name: "Together AI", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.together.xyz/v1", DocsURL: "https://docs.together.ai"},
	{ID: "fireworks", Name: "Fireworks AI", Protocol: ProtocolOpenAICompatible, BaseURL: "https://api.fireworks.ai/inference/v1", DocsURL: "https://docs.fireworks.ai"},
	{ID: "ollama", Name: "Ollama (local)", Protocol: ProtocolOpenAICompatible, BaseURL: "http://localhost:11434/v1", Local: true, DocsURL: "https://github.com/ollama/ollama/blob/main/docs/openai.md"},
	{ID: "lmstudio", Name: "LM Studio (local)", Protocol: ProtocolOpenAICompatible, BaseURL: "http://localhost:1234/v1", Local: true},
	{ID: "llamacpp", Name: "llama.cpp server (local)", Protocol: ProtocolOpenAICompatible, BaseURL: "http://localhost:8080/v1", Local: true},
	{ID: "custom-openai-compatible", Name: "Custom OpenAI-compatible", Protocol: ProtocolOpenAICompatible, BaseURL: "", DocsURL: "https://platform.openai.com/docs/api-reference"},
}

// Presets returns a copy of the predefined provider presets.
func Presets() []Preset {
	out := make([]Preset, len(presetList))
	copy(out, presetList)
	return out
}

// PresetByID returns a predefined provider preset by id.
func PresetByID(id string) (Preset, bool) {
	for _, p := range presetList {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// Connection is a validated provider connection ready for adapter calls.
// APIKey must never be logged or returned to a caller-facing read API.
type Connection struct {
	Preset     string        `json:"preset,omitempty"`
	Protocol   Protocol      `json:"protocol"`
	BaseURL    string        `json:"base_url"`
	APIKey     string        `json:"-"`
	Model      string        `json:"model"`
	APIVersion string        `json:"api_version,omitempty"`
	Timeout    time.Duration `json:"timeout,omitempty"`
}

// Validate checks protocol and endpoint safety. Plain HTTP is accepted only
// for loopback/private hosts (for example local Ollama or a private gateway).
func (c Connection) Validate() error {
	switch c.Protocol {
	case ProtocolOpenAICompatible, ProtocolAnthropic, ProtocolGemini, ProtocolAzureOpenAI:
	default:
		return fmt.Errorf("unsupported AI protocol %q", c.Protocol)
	}
	raw := strings.TrimSpace(c.BaseURL)
	if raw == "" {
		return fmt.Errorf("AI provider base URL is required")
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return fmt.Errorf("AI provider base URL contains control characters")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("AI provider base URL must be a valid http(s) URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("AI provider base URL must use http or https")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("AI provider base URL must not contain credentials, query, or fragment")
	}
	if scheme == "http" && !egress.IsLocalHost(parsed.Hostname()) {
		return fmt.Errorf("AI provider base URL must use https unless the host is loopback/private")
	}
	if strings.TrimSpace(c.Model) == "" {
		return fmt.Errorf("AI provider model is required")
	}
	return nil
}
