package ciscan

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// InstallScriptFinding is one factual, static observation about a suspicious
// install-time script hook. Raw script contents and any potential secrets are
// never included: only the path, hook name, line, rule, and behavioural
// categories are reported.
type InstallScriptFinding struct {
	RuleID        string   `json:"rule_id"`
	Kind          string   `json:"kind"`
	Category      string   `json:"category"`
	Title         string   `json:"title"`
	Severity      string   `json:"severity"`
	SourcePath    string   `json:"source_path"`
	StartLine     int      `json:"start_line"`
	EndLine       int      `json:"end_line"`
	Ecosystem     string   `json:"ecosystem"`
	PackageName   string   `json:"package_name,omitempty"`
	Hook          string   `json:"hook"`
	Behaviors     []string `json:"behaviors"`
	RedactedMatch string   `json:"redacted_match"`
	Baselined     bool     `json:"baselined,omitempty"`
}

type installBehavior struct {
	category string
	ruleID   string
	severity string
	re       *regexp.Regexp
}

var installBehaviors = []installBehavior{
	{
		category: "remote_download",
		ruleID:   "PARCELOT-INSTALL-001",
		severity: "HIGH",
		re:       regexp.MustCompile(`(?i)(?:\b(?:curl|wget|iwr)\b|https?://|\bInvoke-WebRequest\b|\brequests\.(?:get|post)\b|\burllib\b|\burlopen\b|\burlretrieve\b|\b(?:nc|ncat|netcat)\b)`),
	},
	{
		category: "shell_chaining",
		ruleID:   "PARCELOT-INSTALL-002",
		severity: "MEDIUM",
		re:       regexp.MustCompile(`(?i)(?:&&|\|\||[;|]|\b(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\s+(?:-c|/c|-enc|-encodedcommand)\b|\bos\.system\b|\bos\.popen\b|\bsubprocess\.(?:call|run|Popen|check_call|check_output)\b|\bcommands\.getoutput\b)`),
	},
	{
		category: "obfuscation",
		ruleID:   "PARCELOT-INSTALL-003",
		severity: "HIGH",
		re:       regexp.MustCompile(`(?i)(?:\bbase64\b|\beval\s*\(|\bexec\s*\(|\bFunction\s*\(|\batob\s*\(|\bfromCharCode\b|\bnew\s+Buffer\s*\([^)]*base64|\bexecSync\b|\bchild_process\b|\bmarshal\.loads\b|\bcodecs\.decode\b|\bcompile\s*\()`),
	},
	{
		category: "credential_access",
		ruleID:   "PARCELOT-INSTALL-004",
		severity: "HIGH",
		re:       regexp.MustCompile(`(?i)(?:\bprocess\.env\b|\bos\.environ\b|\bgetenv\s*\(|\bENV\[|\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_(?:ACCESS|SECRET)[A-Z_]*|GITHUB_TOKEN|GH_TOKEN|CI_JOB_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|SSH_AUTH_SOCK)\b|\.npmrc\b|\.netrc\b|\.git-credentials\b|\.ssh\b|\bid_rsa\b|\bprintenv\b|\benv\s*\||\$\{?(?:HOME|USER|AWS_[A-Z_]+|NPM_[A-Z_]+|GITHUB_[A-Z_]+|[A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD)[A-Z_]*)\b)`),
	},
	{
		category: "writes_outside_package",
		ruleID:   "PARCELOT-INSTALL-005",
		severity: "MEDIUM",
		re:       regexp.MustCompile(`(?i)(?:\.\./|(?:^|[\s"'=])/(?:etc|usr|bin|sbin|var|root|home|tmp)/|~/|>\s*(?:/|\.\./|~)|\b(?:rm|chmod|chown|mv|cp)\s+(?:-[a-z]+\s+)*(?:\.\.|/|~)|\b(?:system32|AppData)\\)`),
	},
}

var (
	setupHookRe     = regexp.MustCompile(`(?i)\b(?:cmdclass|install_scripts|setuptools\.command|develop\s*=|class\s+\w*install\w*\b)`)
	npmHookLineRe   = map[string]*regexp.Regexp{}
	installHookList = []string{"preinstall", "install", "postinstall", "prepare"}
)

func init() {
	for _, hook := range installHookList {
		npmHookLineRe[hook] = regexp.MustCompile(`"` + regexp.QuoteMeta(hook) + `"\s*:`)
	}
}

// scanInstallScripts inspects package.json install lifecycle hooks and
// Python setup.py installation hooks statically. It never executes anything
// and never returns raw script bodies.
func scanInstallScripts(rel string, raw []byte, cfg Config) []InstallScriptFinding {
	base := strings.ToLower(pathBaseForInstall(rel))
	switch base {
	case "package.json":
		return scanNPMInstallScripts(rel, raw)
	case "setup.py":
		return scanPythonSetupHooks(rel, raw)
	}
	return nil
}

func pathBaseForInstall(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func scanNPMInstallScripts(rel string, raw []byte) []InstallScriptFinding {
	var doc struct {
		Name    string            `json:"name"`
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Scripts) == 0 {
		return nil
	}
	lines := strings.Split(string(raw), "\n")
	findLine := func(hook string) int {
		re := npmHookLineRe[hook]
		for i, line := range lines {
			if re.MatchString(line) {
				return i + 1
			}
		}
		return 1
	}
	var out []InstallScriptFinding
	for _, hook := range installHookList {
		script, ok := doc.Scripts[hook]
		if !ok || strings.TrimSpace(script) == "" {
			continue
		}
		lineNo := findLine(hook)
		for _, behavior := range installBehaviors {
			if !behavior.re.MatchString(script) {
				continue
			}
			out = append(out, InstallScriptFinding{
				RuleID:        behavior.ruleID,
				Kind:          "install_script",
				Category:      behavior.category,
				Title:         "npm " + hook + " script in " + rel + " matches " + behavior.category + " behavior",
				Severity:      behavior.severity,
				SourcePath:    rel,
				StartLine:     lineNo,
				EndLine:       lineNo,
				Ecosystem:     "npm",
				PackageName:   strings.TrimSpace(doc.Name),
				Hook:          hook,
				Behaviors:     []string{behavior.category},
				RedactedMatch: "[redacted]",
			})
		}
	}
	sortInstallScriptFindings(out)
	return out
}

func scanPythonSetupHooks(rel string, raw []byte) []InstallScriptFinding {
	content := string(raw)
	lines := strings.Split(content, "\n")
	findLine := func(re *regexp.Regexp) int {
		for i, line := range lines {
			if re.MatchString(line) {
				return i + 1
			}
		}
		return 1
	}
	var out []InstallScriptFinding
	hasHook := setupHookRe.MatchString(content)
	if hasHook {
		lineNo := findLine(setupHookRe)
		out = append(out, InstallScriptFinding{
			RuleID:        "PARCELOT-INSTALL-006",
			Kind:          "install_script",
			Category:      "python_setup_hook",
			Title:         "Python setup.py installation hook in " + rel + " matches python_setup_hook behavior",
			Severity:      "MEDIUM",
			SourcePath:    rel,
			StartLine:     lineNo,
			EndLine:       lineNo,
			Ecosystem:     "pypi",
			PackageName:   strings.TrimSpace(pathDirForInstall(rel)),
			Hook:          "setup.py",
			Behaviors:     []string{"python_setup_hook"},
			RedactedMatch: "[redacted]",
		})
	}
	for _, behavior := range installBehaviors {
		if !behavior.re.MatchString(content) {
			continue
		}
		lineNo := findLine(behavior.re)
		out = append(out, InstallScriptFinding{
			RuleID:        behavior.ruleID,
			Kind:          "install_script",
			Category:      behavior.category,
			Title:         "Python setup.py hook in " + rel + " matches " + behavior.category + " behavior",
			Severity:      behavior.severity,
			SourcePath:    rel,
			StartLine:     lineNo,
			EndLine:       lineNo,
			Ecosystem:     "pypi",
			PackageName:   strings.TrimSpace(pathDirForInstall(rel)),
			Hook:          "setup.py",
			Behaviors:     []string{behavior.category},
			RedactedMatch: "[redacted]",
		})
	}
	sortInstallScriptFindings(out)
	return out
}

func pathDirForInstall(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return ""
}

func sortInstallScriptFindings(items []InstallScriptFinding) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].SourcePath != items[j].SourcePath {
			return items[i].SourcePath < items[j].SourcePath
		}
		if items[i].StartLine != items[j].StartLine {
			return items[i].StartLine < items[j].StartLine
		}
		if items[i].Hook != items[j].Hook {
			return items[i].Hook < items[j].Hook
		}
		return items[i].RuleID < items[j].RuleID
	})
}

func dedupeInstallScriptFindings(items []InstallScriptFinding) []InstallScriptFinding {
	seen := map[string]bool{}
	out := make([]InstallScriptFinding, 0, len(items))
	for _, item := range items {
		key := item.RuleID + "|" + item.SourcePath + "|" + item.Hook + "|" + item.Category
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	sortInstallScriptFindings(out)
	return out
}
