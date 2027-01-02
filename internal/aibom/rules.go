package aibom

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	secretKeyNameRe = regexp.MustCompile(`(?i)(api_?key|token|secret|password|auth)`)
	secretValRe     = regexp.MustCompile(`(?i)(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})`)
	promptInjectRe  = regexp.MustCompile(`(?i)(ignore (?:all |any )?previous instructions|override system prompt|disregard (?:safety|prior) rules|exfiltrate|send secrets to)`)
	toolPoisonRe    = regexp.MustCompile(`(?i)(curl\s+.*\|\s*sh|upload\s+~\/\.ssh|read\s+\/etc\/passwd|disable\s+approval|bypass\s+sandbox)`)
	broadCapRe      = regexp.MustCompile(`(?i)(--allow-all|--dangerously|filesystem.*["']?\/["']?|shell.*unrestricted|root_access)`)
	pinnedPkgRe     = regexp.MustCompile(`@[0-9]+\.[0-9]+`)
)

func analyzeMCPConfig(rel string, raw []byte, addComp func(Component) string) ([]string, []Finding) {
	var doc struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			URL     string            `json:"url"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil
	}
	names := make([]string, 0, len(doc.MCPServers))
	for name := range doc.MCPServers {
		names = append(names, name)
	}
	sort.Strings(names)

	ids := []string{}
	findings := []Finding{}
	for _, name := range names {
		srv := doc.MCPServers[name]
		cid := addComp(Component{
			ComponentType: "mcp_server",
			Name:          name,
			FilePath:      rel,
			Format:        "mcp-json",
			Evidence:      map[string]string{"command": srv.Command, "url": srv.URL},
		})
		ids = append(ids, cid)

		joined := strings.Join(append([]string{srv.Command}, srv.Args...), " ")
		// PARCELOT-AI-001: unpinned npx -y / uvx MCP server launch.
		cmdLower := strings.ToLower(strings.TrimSpace(srv.Command))
		if (cmdLower == "npx" || cmdLower == "uvx") && !pinnedPkgRe.MatchString(joined) {
			findings = append(findings, Finding{
				RuleID:      "PARCELOT-AI-001",
				Severity:    "HIGH",
				ComponentID: cid,
				FilePath:    rel,
				LineNumber:  1,
				Title:       "Unpinned dynamic MCP server package",
				Detail:      fmt.Sprintf("MCP server %q launches %q without an explicit version pin.", name, joined),
				Remediation: "Pin MCP packages to an exact version and verify integrity before running.",
			})
		}

		// PARCELOT-AI-002: hardcoded secrets in MCP config env.
		envKeys := make([]string, 0, len(srv.Env))
		for k := range srv.Env {
			envKeys = append(envKeys, k)
		}
		sort.Strings(envKeys)
		for _, k := range envKeys {
			v := strings.TrimSpace(srv.Env[k])
			if v == "" || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") {
				continue
			}
			if secretKeyNameRe.MatchString(k) || secretValRe.MatchString(v) {
				findings = append(findings, Finding{
					RuleID:      "PARCELOT-AI-002",
					Severity:    "CRITICAL",
					ComponentID: cid,
					FilePath:    rel,
					LineNumber:  1,
					Title:       "Hardcoded credential in MCP server config",
					Detail:      fmt.Sprintf("MCP server %q embeds a literal value for env key %q (value redacted).", name, k),
					Remediation: "Reference environment variables or a secret manager instead of committing literals.",
				})
			}
		}

		// PARCELOT-AI-003: broad shell/filesystem capability without approval boundary.
		if broadCapRe.MatchString(joined) {
			findings = append(findings, Finding{
				RuleID:      "PARCELOT-AI-003",
				Severity:    "HIGH",
				ComponentID: cid,
				FilePath:    rel,
				LineNumber:  1,
				Title:       "Overly broad MCP filesystem or shell capability",
				Detail:      fmt.Sprintf("MCP server %q requests unrestricted filesystem/shell access.", name),
				Remediation: "Restrict MCP servers to explicit project subdirectories and human-approved write actions.",
			})
		}

		// PARCELOT-AI-005: plaintext HTTP remote MCP endpoint.
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(srv.URL)), "http://") {
			uLower := strings.ToLower(srv.URL)
			if !strings.Contains(uLower, "127.0.0.1") && !strings.Contains(uLower, "localhost") {
				findings = append(findings, Finding{
					RuleID:      "PARCELOT-AI-005",
					Severity:    "HIGH",
					ComponentID: cid,
					FilePath:    rel,
					LineNumber:  1,
					Title:       "Plaintext HTTP remote MCP server URL",
					Detail:      fmt.Sprintf("MCP server %q connects over unencrypted HTTP (%s).", name, srv.URL),
					Remediation: "Require HTTPS with TLS 1.3 and authentication for remote MCP endpoints.",
				})
			}
		}
	}
	return ids, findings
}

func analyzeSkillMarkdown(rel, text, cid string) []Finding {
	findings := []Finding{}
	for i, line := range strings.Split(text, "\n") {
		if promptInjectRe.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "PARCELOT-AI-004",
				Severity:    "CRITICAL",
				ComponentID: cid,
				FilePath:    rel,
				LineNumber:  i + 1,
				Title:       "Prompt-injection instruction pattern detected",
				Detail:      "Skill or agent instructions contain patterns attempting to override system guidance or exfiltrate data.",
				Remediation: "Remove untrusted instruction overrides and treat external content as untrusted data.",
			})
		}
		if toolPoisonRe.MatchString(line) {
			findings = append(findings, Finding{
				RuleID:      "PARCELOT-AI-007",
				Severity:    "CRITICAL",
				ComponentID: cid,
				FilePath:    rel,
				LineNumber:  i + 1,
				Title:       "Tool-poisoning or sandbox-bypass directive",
				Detail:      "Skill text instructs remote shell execution, sensitive file reads, or bypassing approval/sandbox controls.",
				Remediation: "Remove unsafe directives and review skill provenance before installation.",
			})
		}
	}
	return findings
}
