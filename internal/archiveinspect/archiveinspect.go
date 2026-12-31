// Package archiveinspect performs pure static inspection of package archives.
// It never extracts to disk, never executes package code and never returns raw
// script contents or potential secrets; findings reference rule IDs and
// redacted evidence only.
package archiveinspect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxArchiveBytes = 64 << 20
	MaxEntries      = 5000
	MaxTextBytes    = 1 << 20

	RuleNetwork          = "PARCELOT-ARCHIVE-001"
	RuleShellChain       = "PARCELOT-ARCHIVE-002"
	RuleCredentialAccess = "PARCELOT-ARCHIVE-003"
	RuleObfuscation      = "PARCELOT-ARCHIVE-004"
	RuleLifecycleHook    = "PARCELOT-ARCHIVE-005"
	RuleEmbeddedBinary   = "PARCELOT-ARCHIVE-006"
)

type RuleDoc struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

func Rules() []RuleDoc {
	return []RuleDoc{
		{RuleNetwork, "network_call", "HIGH", "Static archive/script contains remote download or network call"},
		{RuleShellChain, "shell_chaining", "MEDIUM", "Static archive/script contains shell command chaining"},
		{RuleCredentialAccess, "credential_access", "HIGH", "Static archive/script references credential paths or secret environment variables"},
		{RuleObfuscation, "obfuscation", "HIGH", "Static archive/script contains base64/eval/dynamic code decoding"},
		{RuleLifecycleHook, "unexpected_lifecycle_hook", "MEDIUM", "Package archive declares an install/lifecycle hook"},
		{RuleEmbeddedBinary, "embedded_binary", "HIGH", "Package archive contains an executable or embedded binary payload"},
	}
}

type Finding struct {
	RuleID      string         `json:"rule_id"`
	Category    string         `json:"category"`
	Severity    string         `json:"severity"`
	Ecosystem   string         `json:"ecosystem"`
	PackageName string         `json:"package_name"`
	Version     string         `json:"version"`
	FilePath    string         `json:"file_path"`
	Line        int            `json:"line"`
	Title       string         `json:"title"`
	Hook        string         `json:"hook,omitempty"`
	Evidence    map[string]any `json:"evidence"`
	Confidence  string         `json:"confidence"`
}

type Result struct {
	Format    string            `json:"format"`
	Ecosystem string            `json:"ecosystem"`
	Package   string            `json:"package_name"`
	Version   string            `json:"version"`
	License   string            `json:"license,omitempty"`
	FileCount int               `json:"file_count"`
	Bytes     int64             `json:"bytes"`
	Findings  []Finding         `json:"findings"`
	Warnings  []string          `json:"warnings"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

type entry struct {
	name string
	data []byte
}

var behaviors = []struct {
	rule, category, severity string
	re                       *regexp.Regexp
}{
	{RuleNetwork, "network_call", "HIGH", regexp.MustCompile(`(?i)(?:\b(?:curl|wget|iwr)\b|https?://|\brequests\.(?:get|post)\b|\burllib\b|\burlopen\b|\b(?:nc|ncat|netcat)\b)`)},
	{RuleShellChain, "shell_chaining", "MEDIUM", regexp.MustCompile(`(?i)(?:&&|\|\||\bsh\s+-c\b|\bos\.system\b|\bos\.popen\b|\bsubprocess\.(?:call|run|Popen|check_call|check_output)\b|\bchild_process\b|\bexecSync\b)`)},
	{RuleCredentialAccess, "credential_access", "HIGH", regexp.MustCompile(`(?i)(?:\bprocess\.env\b|\bos\.environ\b|\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_(?:ACCESS|SECRET)[A-Z_]*|GITHUB_TOKEN|GH_TOKEN|CI_JOB_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|SSH_AUTH_SOCK)\b|\.npmrc\b|\.netrc\b|\.git-credentials\b|\.ssh\b|id_rsa\b)`)},
	{RuleObfuscation, "obfuscation", "HIGH", regexp.MustCompile(`(?i)(?:\bbase64\b|\batob\s*\(|\bfromCharCode\b|\beval\s*\(|\bFunction\s*\(|\bcodecs\.decode\b|\bmarshal\.loads\b)`)},
}

var (
	npmHooks = map[string]*regexp.Regexp{
		"preinstall":  regexp.MustCompile(`"preinstall"\s*:`),
		"install":     regexp.MustCompile(`"install"\s*:`),
		"postinstall": regexp.MustCompile(`"postinstall"\s*:`),
		"prepare":     regexp.MustCompile(`"prepare"\s*:`),
	}
	composerHooks = []string{"pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "post-autoload-dump", "pre-package-install", "post-package-install"}
	setupHookRe   = regexp.MustCompile(`(?i)\b(?:cmdclass|install_scripts|setuptools\.command|class\s+\w*install\w*\b)`)
	nugetExecRe   = regexp.MustCompile(`(?i)<\s*Exec\b|<\s*Target\b[^>]*AfterTargets="[^"]*(?:Build|Pack)`)
)

func baseName(p string) string { return strings.ToLower(path.Base(strings.ReplaceAll(p, "\\", "/"))) }
func extName(p string) string  { return strings.ToLower(path.Ext(p)) }

func isTextCandidate(name string) bool {
	switch baseName(name) {
	case "package.json", "setup.py", "pyproject.toml", "pkg-info", "cargo.toml", "build.rs", "composer.json", "go.mod", "go.sum", "pubspec.yaml", "meta.json":
		return true
	}
	switch extName(name) {
	case ".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".php", ".sh", ".bash", ".ps1", ".cmd", ".bat", ".rs", ".go", ".json", ".toml", ".yaml", ".yml", ".gemspec", ".csproj", ".props", ".targets", ".nuspec":
		return true
	}
	return false
}

func looksBinary(name string, data []byte) bool {
	switch extName(name) {
	case ".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".jar", ".class", ".elf", ".bin", ".out":
		return true
	}
	if len(data) >= 4 {
		if data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
			return true
		}
		if data[0] == 'M' && data[1] == 'Z' {
			return true
		}
		if data[0] == 0xca && data[1] == 0xfe && data[2] == 0xba && data[3] == 0xbe {
			return true
		}
	}
	return false
}

func InspectArchive(raw []byte) (Result, error) {
	if len(raw) == 0 || len(raw) > MaxArchiveBytes {
		return Result{}, fmt.Errorf("archive size is outside 1 byte..%d bytes", MaxArchiveBytes)
	}
	var entries []entry
	format := ""
	switch {
	case len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K':
		format = "zip"
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return Result{}, fmt.Errorf("open zip archive: %w", err)
		}
		if len(zr.File) == 0 || len(zr.File) > MaxEntries {
			return Result{}, fmt.Errorf("archive must contain 1-%d files", MaxEntries)
		}
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			if f.UncompressedSize64 > MaxArchiveBytes {
				return Result{}, errors.New("archive entry exceeds size limit")
			}
			rc, err := f.Open()
			if err != nil {
				return Result{}, err
			}
			data, err := io.ReadAll(io.LimitReader(rc, MaxArchiveBytes+1))
			_ = rc.Close()
			if err != nil || len(data) > MaxArchiveBytes {
				return Result{}, errors.New("archive entry could not be read safely")
			}
			entries = append(entries, entry{name: f.Name, data: data})
		}
	case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b:
		format = "tar.gz"
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return Result{}, fmt.Errorf("open tar.gz archive: %w", err)
		}
		defer func() { _ = gz.Close() }()
		tr := tar.NewReader(gz)
		total := int64(0)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return Result{}, fmt.Errorf("read tar.gz archive: %w", err)
			}
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			if hdr.Typeflag != tar.TypeReg {
				return Result{}, fmt.Errorf("archive entry %q is not a regular file", hdr.Name)
			}
			if len(entries) >= MaxEntries || hdr.Size < 0 || total+hdr.Size > MaxArchiveBytes {
				return Result{}, errors.New("archive exceeds entry or byte limit")
			}
			data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
			if err != nil || int64(len(data)) != hdr.Size {
				return Result{}, errors.New("archive entry could not be read safely")
			}
			total += hdr.Size
			entries = append(entries, entry{name: hdr.Name, data: data})
		}
	default:
		return Result{}, errors.New("unsupported archive format (expected zip or tar.gz)")
	}
	if len(entries) == 0 {
		return Result{}, errors.New("archive contains no regular files")
	}
	return inspectEntries(entries, format)
}

func inspectEntries(entries []entry, format string) (Result, error) {
	res := Result{Format: format, FileCount: len(entries), Findings: []Finding{}, Warnings: []string{}}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.name == "" || strings.HasPrefix(e.name, "/") || strings.Contains(e.name, "\x00") || strings.Contains(e.name, "\\") {
			return Result{}, fmt.Errorf("archive entry %q has an unsafe path", e.name)
		}
		clean := path.Clean(e.name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return Result{}, fmt.Errorf("archive entry %q escapes archive root", e.name)
		}
		if seen[clean] {
			return Result{}, fmt.Errorf("archive contains duplicate entry %q", clean)
		}
		seen[clean] = true
		res.Bytes += int64(len(e.data))
	}
	for _, e := range entries {
		base := baseName(e.name)
		switch base {
		case "package.json":
			var doc struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				License any    `json:"license"`
			}
			if json.Unmarshal(e.data, &doc) == nil && res.Package == "" && strings.TrimSpace(doc.Name) != "" {
				res.Package, res.Version, res.Ecosystem = strings.TrimSpace(doc.Name), strings.TrimSpace(doc.Version), "npm"
				if s, ok := doc.License.(string); ok {
					res.License = strings.TrimSpace(s)
				}
			}
		case "pkg-info":
			if res.Ecosystem == "" {
				res.Ecosystem = "pypi"
				for _, line := range strings.Split(string(e.data), "\n") {
					if v, ok := strings.CutPrefix(line, "Name:"); ok && res.Package == "" {
						res.Package = strings.TrimSpace(v)
					} else if v, ok := strings.CutPrefix(line, "Version:"); ok && res.Version == "" {
						res.Version = strings.TrimSpace(v)
					} else if v, ok := strings.CutPrefix(line, "License:"); ok && res.License == "" {
						res.License = strings.TrimSpace(v)
					}
				}
			}
		case "pyproject.toml", "setup.py":
			if res.Ecosystem == "" {
				res.Ecosystem = "pypi"
			}
		case "cargo.toml":
			if res.Ecosystem == "" {
				res.Ecosystem = "cargo"
			}
		case "composer.json":
			if res.Ecosystem == "" {
				res.Ecosystem = "composer"
			}
		case "go.mod":
			if res.Ecosystem == "" {
				res.Ecosystem = "golang"
			}
		case "pubspec.yaml":
			if res.Ecosystem == "" {
				res.Ecosystem = "pub"
			}
		case "meta.json":
			if res.Ecosystem == "" {
				res.Ecosystem = "gem"
			}
		}
		if strings.HasSuffix(strings.ToLower(e.name), ".gemspec") && res.Ecosystem == "" {
			res.Ecosystem = "gem"
		}
		if (strings.HasSuffix(strings.ToLower(e.name), ".nuspec") || strings.HasSuffix(strings.ToLower(e.name), ".csproj")) && res.Ecosystem == "" {
			res.Ecosystem = "nuget"
		}
	}
	if res.Ecosystem == "" {
		res.Ecosystem = "unknown"
	}
	for _, e := range entries {
		base := baseName(e.name)
		lowerName := strings.ToLower(e.name)
		if looksBinary(e.name, e.data) && !strings.HasSuffix(base, ".json") && !strings.HasSuffix(base, ".toml") {
			res.Findings = append(res.Findings, Finding{
				RuleID: RuleEmbeddedBinary, Category: "embedded_binary", Severity: "HIGH",
				Ecosystem: res.Ecosystem, PackageName: res.Package, Version: res.Version,
				FilePath: path.Clean(e.name), Line: 0, Title: "Archive contains embedded binary or executable payload",
				Evidence:   map[string]any{"size_bytes": len(e.data), "magic": fmt.Sprintf("%x", e.data[:min(4, len(e.data))])},
				Confidence: "high",
			})
		}
		if !isTextCandidate(e.name) {
			continue
		}
		data := e.data
		if len(data) > MaxTextBytes {
			data = data[:MaxTextBytes]
			res.Warnings = append(res.Warnings, "truncated static text analysis for "+path.Clean(e.name))
		}
		text := string(data)
		switch base {
		case "package.json":
			var doc struct {
				Scripts map[string]string `json:"scripts"`
			}
			if json.Unmarshal(e.data, &doc) == nil {
				for _, hook := range []string{"preinstall", "install", "postinstall", "prepare"} {
					script, ok := doc.Scripts[hook]
					if !ok || strings.TrimSpace(script) == "" {
						continue
					}
					line := findLine(text, npmHooks[hook], 1)
					res.Findings = append(res.Findings, baseFinding(res, RuleLifecycleHook, "unexpected_lifecycle_hook", "MEDIUM", e.name, line, "npm lifecycle hook "+hook, hook, map[string]any{"script_chars": len(script)}, "high"))
				}
			}
		case "setup.py":
			if setupHookRe.MatchString(text) {
				res.Findings = append(res.Findings, baseFinding(res, RuleLifecycleHook, "unexpected_lifecycle_hook", "MEDIUM", e.name, findLine(text, setupHookRe, 1), "Python setup.py installation hook", "setup.py", map[string]any{}, "high"))
			}
		case "build.rs":
			res.Findings = append(res.Findings, baseFinding(res, RuleLifecycleHook, "unexpected_lifecycle_hook", "MEDIUM", e.name, 1, "Cargo build script build.rs is present", "build.rs", map[string]any{}, "high"))
		case "composer.json":
			var doc struct {
				Scripts map[string]any `json:"scripts"`
			}
			if json.Unmarshal(e.data, &doc) == nil {
				for _, hook := range composerHooks {
					if _, ok := doc.Scripts[hook]; ok {
						line := findLine(text, regexp.MustCompile(`"`+regexp.QuoteMeta(hook)+`"\s*:`), 1)
						res.Findings = append(res.Findings, baseFinding(res, RuleLifecycleHook, "unexpected_lifecycle_hook", "MEDIUM", e.name, line, "Composer lifecycle hook "+hook, hook, map[string]any{}, "high"))
					}
				}
			}
		}
		if (strings.HasSuffix(lowerName, ".targets") || strings.HasSuffix(lowerName, ".props")) && nugetExecRe.MatchString(text) {
			res.Findings = append(res.Findings, baseFinding(res, RuleLifecycleHook, "unexpected_lifecycle_hook", "MEDIUM", e.name, findLine(text, nugetExecRe, 1), "NuGet build target declares an Exec task", "msbuild-target", map[string]any{}, "medium"))
		}
		for _, b := range behaviors {
			if !b.re.MatchString(text) {
				continue
			}
			res.Findings = append(res.Findings, baseFinding(res, b.rule, b.category, b.severity, e.name, findLine(text, b.re, 1),
				"Static pattern match for "+b.category+" in "+path.Clean(e.name), "", map[string]any{"pattern_category": b.category}, "medium"))
		}
	}
	res.Findings = dedupeSort(res.Findings)
	return res, nil
}

func findLine(content string, re *regexp.Regexp, fallback int) int {
	for i, line := range strings.Split(content, "\n") {
		if re.MatchString(line) {
			return i + 1
		}
	}
	return fallback
}

func baseFinding(res Result, rule, category, severity, file string, line int, title, hook string, evidence map[string]any, confidence string) Finding {
	if evidence == nil {
		evidence = map[string]any{}
	}
	return Finding{
		RuleID: rule, Category: category, Severity: severity, Ecosystem: res.Ecosystem,
		PackageName: res.Package, Version: res.Version, FilePath: path.Clean(file), Line: line,
		Title: title, Hook: hook, Evidence: evidence, Confidence: confidence,
	}
}

func dedupeSort(items []Finding) []Finding {
	seen := map[string]bool{}
	out := make([]Finding, 0, len(items))
	for _, f := range items {
		key := fmt.Sprintf("%s|%s|%s|%d|%s", f.RuleID, f.FilePath, f.Hook, f.Line, f.Category)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].FilePath != out[j].FilePath {
			return out[i].FilePath < out[j].FilePath
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}
