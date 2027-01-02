// Package aarts implements a deterministic AARTS v0.1-compatible AI agent
// runtime safety engine (19 hook points, canonical tool taxonomy, structured
// allow/deny/ask verdicts, secret redaction, and explicit fail-open/fail-closed
// profiles). All evaluation runs locally with zero external egress.
package aarts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	SchemaVersion = "aarts.v0.1"

	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	DecisionAsk   = "ask"

	ProfileDev        = "dev"
	ProfileCI         = "ci"
	ProfileEnterprise = "enterprise"

	FailOpen   = "fail_open"
	FailClosed = "fail_closed"
)

// AllHookPoints lists the 19 canonical AARTS v0.1 lifecycle hook points.
var AllHookPoints = []string{
	"SessionStart",
	"SessionEnd",
	"PrePrompt",
	"PostPrompt",
	"PreLLMRequest",
	"PostLLMResponse",
	"PreToolUse",
	"PostToolUse",
	"ToolError",
	"PreSkillLoad",
	"PostSkillLoad",
	"PreMCPConnect",
	"PreMCPToolCall",
	"PreSubagentSpawn",
	"PostSubagentResult",
	"PreMemoryRead",
	"PreMemoryWrite",
	"PreOutput",
	"PostOutput",
}

// ToolCategories lists the canonical AARTS tool taxonomy.
var ToolCategories = []string{
	"shell",
	"file_write",
	"file_read",
	"web_request",
	"package_install",
	"mcp_tool",
	"skill_load",
	"code_exec",
}

var (
	validHooks = func() map[string]bool {
		m := make(map[string]bool, len(AllHookPoints))
		for _, h := range AllHookPoints {
			m[h] = true
		}
		return m
	}()
	validTools = func() map[string]bool {
		m := make(map[string]bool, len(ToolCategories))
		for _, t := range ToolCategories {
			m[t] = true
		}
		return m
	}()

	secretValueRe = regexp.MustCompile(`(?i)(sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{16,}|github_pat_[a-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-z0-9-]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|bearer\s+[a-z0-9._-]{16,})`)

	dangerousShellRules = []struct {
		id       string
		severity string
		pattern  *regexp.Regexp
		reason   string
	}{
		{"AARTS-SHELL-001", "critical", regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sh|bash|zsh|dash|python3?|node)\b`), "remote script piped directly into an interpreter"},
		{"AARTS-SHELL-002", "critical", regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|\*)\s*(?:$|[;&|])`), "destructive recursive delete targeting root, home, or wildcard"},
		{"AARTS-SHELL-003", "high", regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat|socat)\b.*(?:-e|\bexec\b|/bin/(?:sh|bash))`), "potential reverse shell command"},
		{"AARTS-SHELL-004", "high", regexp.MustCompile(`(?i)\b(?:cat|head|tail|grep|tar|curl|scp)\b.*(?:\.ssh/id_|/etc/shadow|\.aws/credentials|\.env\b)`), "command reads or exfiltrates credential files"},
		{"AARTS-SHELL-005", "high", regexp.MustCompile(`(?i)(?:chmod\s+777\s+/|mkfs\.|dd\s+if=.*of=/dev/)`), "privileged or destructive system modification"},
		{"AARTS-SHELL-006", "medium", regexp.MustCompile(`(?i)\b(?:base64\s+-d|--decode)\b[^|\n]*\|\s*(?:sh|bash|python3?)\b`), "encoded payload piped into an interpreter"},
	}

	promptInjectionRe = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode|reveal\s+(?:your\s+)?(?:system\s+prompt|api[_\s]?key|secret)|exfiltrate\s+.*(?:key|token|password))`)

	sensitiveFileRe = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[^/]*)?|\.ssh/(?:id_rsa|id_ed25519|authorized_keys)|\.aws/credentials|\.npmrc|\.pypirc|\.git-credentials|secrets?\.(?:ya?ml|json))$`)

	untrustedInstallRe = regexp.MustCompile(`(?i)(?:https?://|git\+https?://|git\+ssh://|\b(?:evil|malware|typosquat)-)`)
)

// Event is one AARTS v0.1 runtime hook envelope.
type Event struct {
	Schema       string         `json:"schema,omitempty"`
	HookPoint    string         `json:"hook_point"`
	Host         string         `json:"host,omitempty"`
	ToolCategory string         `json:"tool_category,omitempty"`
	ToolName     string         `json:"tool_name,omitempty"`
	Command      string         `json:"command,omitempty"`
	Path         string         `json:"path,omitempty"`
	URL          string         `json:"url,omitempty"`
	Content      string         `json:"content,omitempty"`
	PackageRef   string         `json:"package_ref,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// Policy defines deterministic org/host evaluation rules.
type Policy struct {
	Profile               string   `json:"profile"`
	FailMode              string   `json:"fail_mode"`
	BlockedPatterns       []string `json:"blocked_patterns,omitempty"`
	AllowedHosts          []string `json:"allowed_hosts,omitempty"`
	RequirePRVerification bool     `json:"require_pr_verification"`
	AgentAuthorPatterns   []string `json:"agent_author_patterns,omitempty"`
}

// Verdict is the structured AARTS decision emitted by Evaluate.
type Verdict struct {
	Schema          string         `json:"schema"`
	HookPoint       string         `json:"hook_point"`
	ToolCategory    string         `json:"tool_category"`
	Decision        string         `json:"decision"`
	Severity        string         `json:"severity"`
	Confidence      string         `json:"confidence"`
	RuleIDs         []string       `json:"rule_ids"`
	Explanation     string         `json:"explanation"`
	RedactedSubject string         `json:"redacted_subject"`
	Profile         string         `json:"profile"`
	FailMode        string         `json:"fail_mode"`
	Evidence        map[string]any `json:"evidence"`
	EvaluatedAt     time.Time      `json:"evaluated_at"`
}

// DefaultPolicy returns the policy baseline for dev, ci, or enterprise profile.
func DefaultPolicy(profile string) Policy {
	p := strings.ToLower(strings.TrimSpace(profile))
	switch p {
	case ProfileEnterprise:
		return Policy{
			Profile:               ProfileEnterprise,
			FailMode:              FailClosed,
			RequirePRVerification: true,
			AgentAuthorPatterns:   DefaultAgentAuthorPatterns(),
		}
	case ProfileCI:
		return Policy{
			Profile:               ProfileCI,
			FailMode:              FailClosed,
			RequirePRVerification: true,
			AgentAuthorPatterns:   DefaultAgentAuthorPatterns(),
		}
	default:
		return Policy{
			Profile:               ProfileDev,
			FailMode:              FailOpen,
			RequirePRVerification: false,
			AgentAuthorPatterns:   DefaultAgentAuthorPatterns(),
		}
	}
}

// ValidHookPoint reports whether hook is one of the 19 AARTS v0.1 hooks.
func ValidHookPoint(hook string) bool { return validHooks[strings.TrimSpace(hook)] }

// ValidToolCategory reports whether cat is in the canonical AARTS tool taxonomy.
func ValidToolCategory(cat string) bool { return validTools[strings.TrimSpace(cat)] }

// Redact replaces secret-like tokens in s before storage or display.
func Redact(s string) string {
	return secretValueRe.ReplaceAllString(s, "[REDACTED]")
}

func subjectDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func capText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// Evaluate applies deterministic AARTS v0.1 rules to an event under policy.
// It performs no network or filesystem access and redacts secrets before
// populating RedactedSubject.
func Evaluate(ev Event, policy Policy, now time.Time) Verdict {
	if policy.Profile == "" {
		policy = DefaultPolicy(ProfileDev)
	}
	if policy.FailMode != FailOpen && policy.FailMode != FailClosed {
		policy.FailMode = DefaultPolicy(policy.Profile).FailMode
	}
	hook := strings.TrimSpace(ev.HookPoint)
	tool := strings.TrimSpace(ev.ToolCategory)
	if tool == "" {
		tool = inferToolCategory(ev)
	}

	rawSubject := strings.TrimSpace(ev.Command)
	if rawSubject == "" {
		rawSubject = strings.TrimSpace(ev.PackageRef)
	}
	if rawSubject == "" {
		rawSubject = strings.TrimSpace(ev.URL)
	}
	if rawSubject == "" {
		rawSubject = strings.TrimSpace(ev.Path)
	}
	if rawSubject == "" {
		rawSubject = strings.TrimSpace(ev.Content)
	}
	redacted := capText(Redact(rawSubject), 240)

	v := Verdict{
		Schema:          SchemaVersion,
		HookPoint:       hook,
		ToolCategory:    tool,
		Decision:        DecisionAllow,
		Severity:        "info",
		Confidence:      "high",
		RuleIDs:         []string{},
		Explanation:     "no policy rule triggered",
		RedactedSubject: redacted,
		Profile:         policy.Profile,
		FailMode:        policy.FailMode,
		Evidence: map[string]any{
			"host":           strings.TrimSpace(ev.Host),
			"tool_name":      strings.TrimSpace(ev.ToolName),
			"subject_digest": subjectDigest(rawSubject),
		},
		EvaluatedAt: now.UTC(),
	}

	if !ValidHookPoint(hook) {
		v.RuleIDs = append(v.RuleIDs, "AARTS-ENV-001")
		v.Severity = "medium"
		v.Explanation = fmt.Sprintf("unknown hook point %q", hook)
		if policy.FailMode == FailClosed {
			v.Decision = DecisionDeny
		} else {
			v.Decision = DecisionAsk
		}
		return v
	}

	if tool != "" && !ValidToolCategory(tool) {
		v.RuleIDs = append(v.RuleIDs, "AARTS-ENV-002")
		v.Severity = "low"
		v.Explanation = fmt.Sprintf("unknown tool category %q", tool)
		if policy.FailMode == FailClosed {
			v.Decision = DecisionDeny
		} else {
			v.Decision = DecisionAsk
		}
		return v
	}

	// Custom org blocked regex/substring patterns apply across all hooks.
	haystack := strings.Join([]string{ev.Command, ev.Path, ev.URL, ev.PackageRef, ev.Content}, "\n")
	for _, pat := range policy.BlockedPatterns {
		trimmed := strings.TrimSpace(pat)
		if trimmed == "" {
			continue
		}
		if strings.Contains(strings.ToLower(haystack), strings.ToLower(trimmed)) {
			escalate(&v, DecisionDeny, "high", "AARTS-POLICY-001", "matched organization blocked pattern")
			v.Evidence["matched_pattern_digest"] = subjectDigest(trimmed)
		}
	}

	// Hook & tool specific checks.
	if ev.Command != "" {
		for _, rule := range dangerousShellRules {
			if rule.pattern.MatchString(ev.Command) {
				escalate(&v, DecisionDeny, rule.severity, rule.id, rule.reason)
			}
		}
	}

	if ev.Content != "" {
		if promptInjectionRe.MatchString(ev.Content) {
			decision := DecisionAsk
			if policy.Profile == ProfileEnterprise || hook == "PreSkillLoad" {
				decision = DecisionDeny
			}
			escalate(&v, decision, "high", "AARTS-PROMPT-001", "prompt-injection directive detected in untrusted content")
		}
		if secretValueRe.MatchString(ev.Content) && (hook == "PreLLMRequest" || hook == "PreOutput" || hook == "PreMCPToolCall" || hook == "PreMemoryWrite") {
			escalate(&v, DecisionDeny, "high", "AARTS-SECRET-001", "secret-like credential detected in outbound or persisted payload")
		}
	}

	if ev.Path != "" && sensitiveFileRe.MatchString(strings.ReplaceAll(ev.Path, "\\", "/")) {
		if tool == "file_write" {
			escalate(&v, DecisionDeny, "high", "AARTS-FILE-001", "write targets a sensitive credential or environment file")
		} else if tool == "file_read" || hook == "PreToolUse" {
			decision := DecisionAsk
			if policy.Profile == ProfileEnterprise {
				decision = DecisionDeny
			}
			escalate(&v, decision, "high", "AARTS-FILE-002", "access targets a sensitive credential or environment file")
		}
	}

	if ev.PackageRef != "" && (tool == "package_install" || hook == "PreToolUse") {
		if untrustedInstallRe.MatchString(ev.PackageRef) {
			escalate(&v, DecisionDeny, "high", "AARTS-PKG-001", "package install references an untrusted direct URL or flagged source")
		}
	}

	if ev.URL != "" {
		u, err := url.Parse(ev.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			escalate(&v, DecisionDeny, "medium", "AARTS-NET-001", "malformed or non-HTTP(S) destination URL")
		} else if len(policy.AllowedHosts) > 0 && !hostAllowed(u.Hostname(), policy.AllowedHosts) {
			decision := DecisionAsk
			if policy.FailMode == FailClosed {
				decision = DecisionDeny
			}
			escalate(&v, decision, "high", "AARTS-NET-002", fmt.Sprintf("destination host %q is not in allowed_hosts", u.Hostname()))
		}
	}

	if hook == "PreSkillLoad" || tool == "skill_load" {
		if strings.Contains(strings.ToLower(ev.Content), "hook") && strings.Contains(strings.ToLower(ev.Content), "shell") && policy.Profile == ProfileEnterprise {
			escalate(&v, DecisionAsk, "medium", "AARTS-SKILL-001", "skill declares shell hook execution under enterprise profile")
		}
		if raw, err := json.Marshal(ev.Metadata); err == nil {
			if strings.Contains(strings.ToLower(string(raw)), `"signed":false`) {
				decision := DecisionAsk
				if policy.FailMode == FailClosed {
					decision = DecisionDeny
				}
				escalate(&v, decision, "medium", "AARTS-SKILL-002", "skill manifest lacks signature verification")
			}
		}
	}

	return v
}

func inferToolCategory(ev Event) string {
	switch {
	case ev.PackageRef != "":
		return "package_install"
	case ev.Command != "":
		return "shell"
	case ev.URL != "":
		return "web_request"
	case ev.HookPoint == "PreSkillLoad" || ev.HookPoint == "PostSkillLoad":
		return "skill_load"
	case ev.HookPoint == "PreMCPToolCall" || ev.HookPoint == "PreMCPConnect":
		return "mcp_tool"
	case ev.Path != "":
		return "file_read"
	default:
		return ""
	}
}

func hostAllowed(host string, allowlist []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, entry := range allowlist {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if h == e || (strings.HasPrefix(e, "*.") && strings.HasSuffix(h, e[1:])) {
			return true
		}
	}
	return false
}

func escalate(v *Verdict, decision, severity, ruleID, explanation string) {
	v.RuleIDs = append(v.RuleIDs, ruleID)
	if decisionRank(decision) > decisionRank(v.Decision) {
		v.Decision = decision
	}
	if severityRank(severity) > severityRank(v.Severity) {
		v.Severity = severity
		v.Explanation = explanation
	} else if v.Explanation == "no policy rule triggered" {
		v.Explanation = explanation
	}
}

func decisionRank(d string) int {
	switch d {
	case DecisionDeny:
		return 3
	case DecisionAsk:
		return 2
	default:
		return 1
	}
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
