package mcp

import (
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/aarts"
)

// GatewayPolicy controls third-party MCP server tool access and AARTS checks (P30-05).
type GatewayPolicy struct {
	ServerName   string   `json:"server_name"`
	AllowedTools []string `json:"allowed_tools"`
	DeniedTools  []string `json:"denied_tools"`
	MaxRPM       int      `json:"max_rpm"`
	RequireAARTS bool     `json:"require_aarts"`
	Enabled      bool     `json:"enabled"`
}

// GatewayDecision records the allow/deny verdict for one proxied MCP tool call.
type GatewayDecision struct {
	Allowed         bool     `json:"allowed"`
	Reason          string   `json:"reason"`
	RedactedPreview string   `json:"redacted_preview"`
	RuleIDs         []string `json:"rule_ids"`
}

func strInList(list []string, target string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	for _, v := range list {
		if strings.ToLower(strings.TrimSpace(v)) == t {
			return true
		}
	}
	return false
}

// EvaluateGatewayCall checks tool allowlist/denylist, RPM limits, redacts secrets,
// and optionally runs the AARTS PreMCPToolCall rule engine.
func EvaluateGatewayCall(pol GatewayPolicy, toolName, payload string, currentRPM int, aartsPol aarts.Policy) GatewayDecision {
	redacted := aarts.Redact(payload)
	if !pol.Enabled {
		return GatewayDecision{Allowed: false, Reason: "MCP gateway policy for server is disabled", RedactedPreview: redacted}
	}
	if strInList(pol.DeniedTools, toolName) {
		return GatewayDecision{Allowed: false, Reason: "tool is explicitly denied by gateway policy", RedactedPreview: redacted, RuleIDs: []string{"MCP-GW-DENY"}}
	}
	if len(pol.AllowedTools) > 0 && !strInList(pol.AllowedTools, toolName) {
		return GatewayDecision{Allowed: false, Reason: "tool is not in gateway allowed_tools list", RedactedPreview: redacted, RuleIDs: []string{"MCP-GW-ALLOWLIST"}}
	}
	if pol.MaxRPM > 0 && currentRPM >= pol.MaxRPM {
		return GatewayDecision{Allowed: false, Reason: "per-server RPM limit reached", RedactedPreview: redacted, RuleIDs: []string{"MCP-GW-RATELIMIT"}}
	}
	if pol.RequireAARTS {
		v := aarts.Evaluate(aarts.Event{
			HookPoint:    "PreMCPToolCall",
			Host:         pol.ServerName,
			ToolCategory: "mcp_tool",
			ToolName:     toolName,
			Content:      payload,
		}, aartsPol, time.Now().UTC())
		if v.Decision == aarts.DecisionDeny {
			return GatewayDecision{Allowed: false, Reason: v.Explanation, RedactedPreview: redacted, RuleIDs: v.RuleIDs}
		}
	}
	return GatewayDecision{Allowed: true, Reason: "allowed", RedactedPreview: redacted}
}
