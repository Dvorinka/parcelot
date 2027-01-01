package ingest

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// EngineFinding is the minimal normalized evidence from one imported engine
// used for cross-engine correlation. Raw document artifacts remain untouched.
type EngineFinding struct {
	ScanRequestID string         `json:"scan_request_id,omitempty"`
	SourceFormat  string         `json:"source_format"`
	EngineName    string         `json:"engine_name"`
	EngineVersion string         `json:"engine_version,omitempty"`
	RuleID        string         `json:"rule_id"`
	Title         string         `json:"title"`
	Severity      string         `json:"severity"`
	Message       string         `json:"message"`
	SourcePath    string         `json:"source_path"`
	StartLine     int            `json:"start_line"`
	EndLine       int            `json:"end_line"`
	Evidence      map[string]any `json:"evidence,omitempty"`
	Properties    map[string]any `json:"properties,omitempty"`
}

// EngineEvidence preserves one engine's contribution to a logical finding.
type EngineEvidence struct {
	ScanRequestID string         `json:"scan_request_id,omitempty"`
	SourceFormat  string         `json:"source_format"`
	EngineName    string         `json:"engine_name"`
	EngineVersion string         `json:"engine_version,omitempty"`
	RuleID        string         `json:"rule_id"`
	Title         string         `json:"title"`
	Severity      string         `json:"severity"`
	Message       string         `json:"message"`
	SourcePath    string         `json:"source_path"`
	StartLine     int            `json:"start_line"`
	EndLine       int            `json:"end_line"`
	Evidence      map[string]any `json:"evidence,omitempty"`
}

// CorrelationGroup is one logical root-cause finding with every engine's
// evidence preserved and explicit agreement/conflict flags.
type CorrelationGroup struct {
	ImageDigest     string           `json:"image_digest,omitempty"`
	CorrelationKey  string           `json:"correlation_key"`
	VulnerabilityID string           `json:"vulnerability_id,omitempty"`
	PackagePURL     string           `json:"package_purl,omitempty"`
	SourcePath      string           `json:"source_path,omitempty"`
	StartLine       int              `json:"start_line,omitempty"`
	Severity        string           `json:"severity"`
	Agreement       string           `json:"agreement"` // single | unanimous | conflicting
	Conflicts       []string         `json:"conflicts"`
	Evidence        []EngineEvidence `json:"evidence"`
}

var vulnerabilityPattern = regexp.MustCompile(`(?i)\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|MAL-\d{4}-\d{3,})\b`)
var purlPattern = regexp.MustCompile(`pkg:[A-Za-z0-9.+-]+/[A-Za-z0-9._@%:+-]+`)

func mapString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key].(string); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func extractVulnerabilityID(f EngineFinding) string {
	for _, key := range []string{"vulnerability_id", "cve", "cve_id", "advisory_id", "vuln_id", "ghsa", "id"} {
		if v := strings.TrimSpace(mapString(f.Properties, key)); v != "" && vulnerabilityPattern.MatchString(v) {
			if m := vulnerabilityPattern.FindString(v); m != "" {
				return strings.ToUpper(m)
			}
		}
		if v := strings.TrimSpace(mapString(f.Evidence, key)); v != "" && vulnerabilityPattern.MatchString(v) {
			if m := vulnerabilityPattern.FindString(v); m != "" {
				return strings.ToUpper(m)
			}
		}
	}
	for _, text := range []string{f.Title, f.Message, f.RuleID} {
		if m := vulnerabilityPattern.FindString(text); m != "" {
			return strings.ToUpper(m)
		}
	}
	return ""
}

func extractPURL(f EngineFinding) string {
	for _, key := range []string{"package_purl", "purl"} {
		if v := strings.TrimSpace(mapString(f.Properties, key)); v != "" {
			return v
		}
		if v := strings.TrimSpace(mapString(f.Evidence, key)); v != "" {
			return v
		}
	}
	for _, text := range []string{mapString(f.Evidence, "package"), f.Title, f.Message, f.RuleID} {
		if m := purlPattern.FindString(text); m != "" {
			return m
		}
	}
	return ""
}

func correlationKey(vulnID, purl, image, path string, f EngineFinding) string {
	// A shared file or package alone does not identify a rule.
	rule := ""
	if vulnID == "" {
		rule = strings.TrimSpace(f.RuleID)
	}
	return identityDigest(vulnID, purl, image, path, strconv.Itoa(f.StartLine), rule)
}

func normalizedSeverity(sev string) string {
	s := strings.ToUpper(strings.TrimSpace(sev))
	switch s {
	case "MODERATE":
		return "MEDIUM"
	case "":
		return "UNKNOWN"
	}
	return s
}

// Correlate groups engine findings by root cause (vulnerability id, package
// purl, source path/location) while preserving one evidence entry per engine.
// Distinct severities or locations are reported as conflicts instead of being
// silently overwritten. Output is deterministic.
func Correlate(findings []EngineFinding) []CorrelationGroup {
	groups := map[string]*CorrelationGroup{}
	order := []string{}
	for _, f := range findings {
		vulnID := extractVulnerabilityID(f)
		purl := extractPURL(f)
		path := strings.TrimSpace(f.SourcePath)
		line := f.StartLine
		image := mapString(f.Properties, "image_digest")
		if image == "" {
			image = mapString(f.Evidence, "image_digest")
		}
		key := correlationKey(vulnID, purl, image, path, f)
		group, ok := groups[key]
		if !ok {
			group = &CorrelationGroup{
				CorrelationKey: key, ImageDigest: image, VulnerabilityID: vulnID, PackagePURL: purl,
				SourcePath: path, StartLine: line, Conflicts: []string{}, Evidence: []EngineEvidence{},
			}
			groups[key] = group
			order = append(order, key)
		}
		group.Evidence = append(group.Evidence, EngineEvidence{
			ScanRequestID: f.ScanRequestID, SourceFormat: f.SourceFormat, EngineName: f.EngineName, EngineVersion: f.EngineVersion,
			RuleID: f.RuleID, Title: f.Title, Severity: f.Severity, Message: f.Message,
			SourcePath: f.SourcePath, StartLine: f.StartLine, EndLine: f.EndLine, Evidence: f.Evidence,
		})
	}
	sort.Strings(order)
	out := make([]CorrelationGroup, 0, len(order))
	for _, key := range order {
		g := groups[key]
		sort.SliceStable(g.Evidence, func(i, j int) bool {
			a, b := g.Evidence[i], g.Evidence[j]
			if a.EngineName != b.EngineName {
				return a.EngineName < b.EngineName
			}
			if a.SourceFormat != b.SourceFormat {
				return a.SourceFormat < b.SourceFormat
			}
			if a.RuleID != b.RuleID {
				return a.RuleID < b.RuleID
			}
			return a.ScanRequestID < b.ScanRequestID
		})
		severities := map[string]bool{}
		engines := map[string]bool{}
		locations := map[string]bool{}
		for _, ev := range g.Evidence {
			engines[strings.ToLower(strings.TrimSpace(ev.EngineName))] = true
			severities[normalizedSeverity(ev.Severity)] = true
			location := ev.SourcePath + "\x00" + strconv.Itoa(ev.StartLine)
			if ev.EndLine > ev.StartLine {
				location += "-" + strconv.Itoa(ev.EndLine)
			}
			locations[location] = true
		}
		sevList := sortedKeys(severities)
		locList := sortedKeys(locations)
		if len(sevList) > 1 {
			g.Conflicts = append(g.Conflicts, "severity differs: "+strings.Join(sevList, ", "))
		}
		if len(locList) > 1 {
			parts := make([]string, 0, len(locList))
			for _, loc := range locList {
				parts = append(parts, strings.ReplaceAll(loc, "\x00", ":"))
			}
			g.Conflicts = append(g.Conflicts, "location differs: "+strings.Join(parts, ", "))
		}
		sort.Strings(g.Conflicts)
		// Choose the highest severity as the group summary; never hide conflicts.
		rank := map[string]int{"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
		best := "UNKNOWN"
		for _, sev := range sevList {
			if rank[sev] > rank[best] {
				best = sev
			}
		}
		g.Severity = best
		switch {
		case len(g.Conflicts) > 0:
			g.Agreement = "conflicting"
		case len(engines) > 1:
			g.Agreement = "unanimous"
		default:
			g.Agreement = "single"
		}
		out = append(out, *g)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
