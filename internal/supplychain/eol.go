package supplychain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/egress"
)

// fallbackEOL maps product -> cycle -> EOL date. It is the offline authority
// for tests and air-gapped runs; live endoflife.date data overrides it when
// reachable. Dates are cycle end-of-life dates, not support marketing dates.
var fallbackEOL = map[string]map[string]string{
	"nodejs": {"14": "2023-04-30", "16": "2023-09-11", "18": "2025-04-30", "20": "2026-04-30", "22": "2027-04-30", "24": "2028-04-30"},
	"python": {"3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-31", "3.11": "2027-10-31", "3.12": "2028-10-31", "3.13": "2029-10-31", "3.14": "2030-10-31"},
	"go":     {"1.20": "2025-02-01", "1.21": "2025-08-01", "1.22": "2026-02-01", "1.23": "2026-08-01", "1.24": "2027-02-01", "1.25": "2027-08-01"},
	"ruby":   {"3.0": "2024-04-08", "3.1": "2025-04-01", "3.2": "2026-03-31", "3.3": "2027-03-31", "3.4": "2028-03-31"},
	"php":    {"7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-08", "8.3": "2027-12-08", "8.4": "2028-12-08"},
	"dotnet": {"6.0": "2024-11-12", "7.0": "2024-05-14", "8.0": "2026-11-10", "9.0": "2026-05-12"},
	"java":   {"8": "2030-09-30", "11": "2026-09-30", "17": "2029-09-30", "21": "2032-09-30"},
}

type runtimeRef struct {
	product string
	cycle   string
	version string
	source  string
}

var (
	versionExtractRe = regexp.MustCompile(`(\d+(?:\.\d+){0,2})`)
	goModRe          = regexp.MustCompile(`(?m)^go\s+(\d+\.\d+)`)
	rubyGemfileRe    = regexp.MustCompile(`ruby\s+["'](\d+\.\d+)["']`)
	dockerFromRe     = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)`)
	pythonVersionRe  = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?)`)
	csprojTfmRe      = regexp.MustCompile(`<TargetFramework>(net(\d+\.\d+))</TargetFramework>`)
	composerPHPRe    = regexp.MustCompile(`"php"\s*:\s*"([^"]+)"`)
)

func extractRuntimes(files map[string]string) []runtimeRef {
	var out []runtimeRef
	add := func(product, rawVersion, source string, majorOnly bool) {
		v := strings.TrimSpace(rawVersion)
		if v == "" {
			return
		}
		m := versionExtractRe.FindString(v)
		if m == "" {
			return
		}
		cycle := m
		if majorOnly {
			cycle = strings.Split(m, ".")[0]
		}
		out = append(out, runtimeRef{product: product, cycle: cycle, version: m, source: source})
	}
	for _, path := range sortedKeys(files) {
		content := files[path]
		base := pathBase(path)
		switch {
		case base == "package.json":
			if engines := parsePackageJSONEngines(content); engines != nil {
				if node, ok := engines["node"]; ok {
					add("nodejs", node, path, true)
				}
			}
		case base == ".nvmrc":
			add("nodejs", content, path, true)
		case base == ".python-version":
			add("python", content, path, false)
		case base == ".tool-versions":
			for _, line := range strings.Split(content, "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					switch fields[0] {
					case "nodejs":
						add("nodejs", fields[1], path, true)
					case "python":
						add("python", fields[1], path, false)
					case "golang", "go":
						add("go", fields[1], path, false)
					case "ruby":
						add("ruby", fields[1], path, false)
					}
				}
			}
		case base == "go.mod":
			if m := goModRe.FindStringSubmatch(content); m != nil {
				add("go", m[1], path, false)
			}
		case base == "Gemfile":
			if m := rubyGemfileRe.FindStringSubmatch(content); m != nil {
				add("ruby", m[1], path, false)
			}
		case strings.HasPrefix(base, "Dockerfile") || strings.HasSuffix(base, ".dockerfile"):
			for _, m := range dockerFromRe.FindAllStringSubmatch(content, -1) {
				image := m[1]
				name, tag, _ := strings.Cut(image, ":")
				name = strings.ToLower(name)
				if idx := strings.LastIndex(name, "/"); idx >= 0 {
					name = name[idx+1:]
				}
				switch name {
				case "node":
					add("nodejs", tag, path, true)
				case "python":
					add("python", tag, path, false)
				case "golang":
					add("go", tag, path, false)
				case "ruby":
					add("ruby", tag, path, false)
				case "php":
					add("php", tag, path, false)
				case "temurin", "openjdk", "corretto", "zulu", "amazoncorretto", "microsoft-openjdk":
					add("java", tag, path, true)
				}
				if strings.Contains(image, "dotnet") || strings.Contains(image, "aspnet") || strings.Contains(image, "sdk:") && strings.Contains(image, "dotnet") {
					add("dotnet", tag, path, false)
				}
			}
		case base == "composer.json":
			if m := composerPHPRe.FindStringSubmatch(content); m != nil {
				add("php", m[1], path, false)
			}
		case strings.HasSuffix(base, ".csproj"):
			if m := csprojTfmRe.FindStringSubmatch(content); m != nil {
				add("dotnet", m[2], path, false)
			}
		case base == "pyproject.toml":
			// requires-python = ">=3.9"
			if idx := strings.Index(content, "requires-python"); idx >= 0 {
				rest := content[idx:]
				if m := pythonVersionRe.FindString(rest); m != "" {
					add("python", m, path, false)
				}
			}
		}
	}
	return out
}

func fallbackEOLDate(product, cycle string) (time.Time, bool) {
	cycles, ok := fallbackEOL[product]
	if !ok {
		return time.Time{}, false
	}
	raw, ok := cycles[cycle]
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", raw)
	return t, err == nil
}

type eolAPIRelease struct {
	Cycle string          `json:"cycle"`
	EOL   json.RawMessage `json:"eol"`
}

// eolSourceFallback is the truthful source label for values served by the
// built-in EOL table rather than a live upstream response.
const eolSourceFallback = "builtin-fallback"

// validateEOLBaseURL checks the configured EOL API base URL. Plain http is
// allowed only for a loopback/private source (for example a self-hosted mirror).
func validateEOLBaseURL(raw string) (*url.URL, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n") {
		return nil, false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, false
	}
	if scheme == "http" && !egress.IsLocalHost(u.Hostname()) {
		return nil, false
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	return u, true
}

func fetchEOLDate(ctx context.Context, client *http.Client, baseURL, product, cycle string) (time.Time, bool, string) {
	fallback := func() (time.Time, bool, string) {
		t, ok := fallbackEOLDate(product, cycle)
		return t, ok, eolSourceFallback
	}
	if client == nil {
		return fallback()
	}
	if baseURL == "" {
		baseURL = "https://endoflife.date"
	}
	base, ok := validateEOLBaseURL(baseURL)
	if !ok {
		return fallback()
	}
	reqURL := base.String() + "/api/" + url.PathEscape(product) + ".json"
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return fallback()
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Parcelot/1.0 supply-chain")
	resp, err := client.Do(req)
	if err != nil {
		return fallback()
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fallback()
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fallback()
	}
	var releases []eolAPIRelease
	if err := json.Unmarshal(body, &releases); err != nil {
		return fallback()
	}
	source := base.Hostname()
	for _, r := range releases {
		if r.Cycle != cycle {
			continue
		}
		var dateStr string
		if err := json.Unmarshal(r.EOL, &dateStr); err == nil && dateStr != "" {
			if t, perr := time.Parse("2006-01-02", dateStr); perr == nil {
				return t, true, source
			}
		}
		var isEOL bool
		if err := json.Unmarshal(r.EOL, &isEOL); err == nil && isEOL {
			// API says EOL without a date: treat cutoff as yesterday for
			// classification purposes only in detail; signal still flags.
			return time.Time{}, true, source
		}
	}
	return fallback()
}

func evaluateEOL(ctx context.Context, in Input) []Signal {
	refs := extractRuntimes(in.Files)
	if len(refs) == 0 {
		return nil
	}
	var eolClient *http.Client
	eolBase := strings.TrimSpace(in.EOLBaseURL)
	offline := in.Offline || egress.OfflineRequested()
	if !offline {
		eolClient = defaultHTTPClient
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var out []Signal
	for _, ref := range refs {
		eolDate, ok, source := fetchEOLDate(ctx, eolClient, eolBase, ref.product, ref.cycle)
		if !ok {
			continue
		}
		unknownDate := eolDate.IsZero()
		days := -1
		isEOL := unknownDate
		if !unknownDate {
			days = int(eolDate.Sub(now).Hours() / 24)
			isEOL = !eolDate.After(now)
		}
		approaching := !isEOL && !unknownDate && days < 90
		if !isEOL && !approaching {
			continue
		}
		severity := "medium"
		status := "approaching end-of-life"
		if isEOL {
			severity = "high"
			status = "end-of-life"
		}
		eolStr := ""
		if !unknownDate {
			eolStr = eolDate.Format("2006-01-02")
		}
		out = append(out, Signal{
			Kind: KindEOLRuntime, PackageName: ref.product, Ecosystem: "", Severity: severity,
			Title:  fmt.Sprintf("%s %s runtime is %s (EOL %s)", ref.product, ref.version, status, eolStr),
			Source: source,
			Detail: map[string]any{
				"product": ref.product, "cycle": ref.cycle, "version": ref.version,
				"eol_date": eolStr, "eol": isEOL, "approaching_eol": approaching,
				"days_until_eol": days, "source_path": ref.source,
				"data_source": source, "offline": offline,
			},
		})
	}
	return out
}

// ParseVersionMajor is a small helper kept for callers/tests.
func ParseVersionMajor(v string) int {
	m := versionExtractRe.FindString(v)
	if m == "" {
		return 0
	}
	n, _ := strconv.Atoi(strings.Split(m, ".")[0])
	return n
}
