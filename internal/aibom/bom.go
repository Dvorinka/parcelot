// Package aibom discovers AI/ML SDKs, model artifacts, MCP servers, and agent
// skill definitions into a deterministic AI-BOM (CycloneDX 1.6 ML-BOM) and
// evaluates static agent supply-chain risk rules PARCELOT-AI-001..007.
package aibom

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const Schema = "parcelot.aibom.v1"

// Component is one discovered AI SDK, model artifact, MCP server, or skill file.
type Component struct {
	ID            string            `json:"id"`
	ComponentType string            `json:"component_type"` // sdk | model | mcp_server | skill
	Name          string            `json:"name"`
	Version       string            `json:"version,omitempty"`
	FilePath      string            `json:"file_path"`
	Format        string            `json:"format,omitempty"`
	Evidence      map[string]string `json:"evidence,omitempty"`
}

// Finding is one PARCELOT-AI-001..007 security observation.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	ComponentID string `json:"component_id,omitempty"`
	FilePath    string `json:"file_path"`
	LineNumber  int    `json:"line_number"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// Report bundles discovered components and risk findings for a scan.
type Report struct {
	Schema      string      `json:"schema"`
	GeneratedAt time.Time   `json:"generated_at"`
	Target      string      `json:"target,omitempty"`
	Components  []Component `json:"components"`
	Findings    []Finding   `json:"findings"`
}

var (
	sdkPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"openai", regexp.MustCompile(`(?i)(?:^|["'/\s])(openai)(?:["'\s:@=]|$)`)},
		{"anthropic", regexp.MustCompile(`(?i)(?:^|["'/\s])(@anthropic-ai/sdk|anthropic)(?:["'\s:@=]|$)`)},
		{"google-genai", regexp.MustCompile(`(?i)(?:^|["'/\s])(@google/genai|google-genai|google-generativeai)(?:["'\s:@=]|$)`)},
		{"huggingface", regexp.MustCompile(`(?i)(?:^|["'/\s])(transformers|huggingface_hub|@huggingface/)(?:["'\s:@=/]|$)`)},
		{"langchain", regexp.MustCompile(`(?i)(?:^|["'/\s])(langchain|@langchain/)(?:["'\s:@=/]|$)`)},
		{"ollama", regexp.MustCompile(`(?i)(?:^|["'/\s])(ollama)(?:["'\s:@=]|$)`)},
		{"vllm", regexp.MustCompile(`(?i)(?:^|["'/\s])(vllm)(?:["'\s:@=]|$)`)},
	}
	modelExtRe = regexp.MustCompile(`(?i)\b([A-Za-z0-9._/-]+\.(?:gguf|safetensors|pt|pth|pkl|onnx))\b`)
)

func isManifestFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "package.json", "requirements.txt", "pyproject.toml", "go.mod", "cargo.toml":
		return true
	}
	return false
}

func isMCPConfigFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == ".mcp.json" || base == "mcp.json" || base == "claude_desktop_config.json" || strings.Contains(strings.ToLower(rel), "mcp") && strings.HasSuffix(base, ".json")
}

func isSkillFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == "skill.md" || (strings.Contains(strings.ToLower(rel), ".agents/skills") && strings.HasSuffix(base, ".md"))
}

// ScanFiles discovers AI-BOM components and evaluates PARCELOT-AI-001..007 deterministically.
func ScanFiles(target string, files map[string][]byte, now time.Time) Report {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	comps := []Component{}
	seen := map[string]bool{}
	addComp := func(c Component) string {
		key := fmt.Sprintf("%s|%s|%s", c.ComponentType, c.Name, c.FilePath)
		if seen[key] {
			return ""
		}
		seen[key] = true
		c.ID = fmt.Sprintf("ai-%04d", len(comps)+1)
		comps = append(comps, c)
		return c.ID
	}

	findings := []Finding{}

	for _, rel := range paths {
		raw := files[rel]
		text := string(raw)

		if isManifestFile(rel) {
			for _, pat := range sdkPatterns {
				if pat.re.MatchString(text) {
					addComp(Component{
						ComponentType: "sdk",
						Name:          pat.name,
						FilePath:      rel,
						Format:        filepath.Base(rel),
					})
				}
			}
		}

		for _, m := range modelExtRe.FindAllStringSubmatch(text, 20) {
			ref := m[1]
			ext := strings.ToLower(filepath.Ext(ref))
			cid := addComp(Component{
				ComponentType: "model",
				Name:          ref,
				FilePath:      rel,
				Format:        strings.TrimPrefix(ext, "."),
			})
			if ext == ".pt" || ext == ".pth" || ext == ".pkl" {
				findings = append(findings, Finding{
					RuleID:      "PARCELOT-AI-006",
					Severity:    "HIGH",
					ComponentID: cid,
					FilePath:    rel,
					LineNumber:  1,
					Title:       "Unsafe pickle-based model weight format",
					Detail:      fmt.Sprintf("Model artifact %q uses %s which can execute arbitrary code on load.", ref, ext),
					Remediation: "Prefer safetensors or GGUF model formats with SHA-256 digest verification.",
				})
			}
		}

		if isMCPConfigFile(rel) {
			compIDs, mcpFindings := analyzeMCPConfig(rel, raw, addComp)
			_ = compIDs
			findings = append(findings, mcpFindings...)
		}

		if isSkillFile(rel) {
			cid := addComp(Component{
				ComponentType: "skill",
				Name:          filepath.Base(filepath.Dir(rel)),
				FilePath:      rel,
				Format:        "markdown",
			})
			findings = append(findings, analyzeSkillMarkdown(rel, text, cid)...)
		}
	}

	return Report{
		Schema:      Schema,
		GeneratedAt: now.UTC(),
		Target:      target,
		Components:  comps,
		Findings:    findings,
	}
}

// ToCycloneDX16 renders the AI-BOM report as a CycloneDX 1.6 ML-BOM document.
func ToCycloneDX16(r Report) map[string]any {
	components := make([]map[string]any, 0, len(r.Components))
	for _, c := range r.Components {
		ctype := "library"
		switch c.ComponentType {
		case "model":
			ctype = "machine-learning-model"
		case "mcp_server", "skill":
			ctype = "application"
		}
		components = append(components, map[string]any{
			"type":    ctype,
			"bom-ref": c.ID,
			"name":    c.Name,
			"properties": []map[string]string{
				{"name": "parcelot:aibom_type", "value": c.ComponentType},
				{"name": "parcelot:file_path", "value": c.FilePath},
				{"name": "parcelot:format", "value": c.Format},
			},
		})
	}
	return map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"metadata": map[string]any{
			"timestamp": r.GeneratedAt.UTC().Format(time.RFC3339),
			"tools":     []map[string]string{{"vendor": "Parcelot", "name": "parcelot-aibom", "version": "2.5.0"}},
		},
		"components": components,
	}
}
