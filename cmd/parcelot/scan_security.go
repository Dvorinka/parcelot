package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/malware"
	"github.com/dvorinka/parcelot/internal/threatioc"
)

func severityRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func runScanSecuritySubcommand(args []string) error {
	if len(args) == 0 {
		return &exitError{code: exitUsage, msg: "usage: parcelot scan <security|malware|threat> [flags] [path]"}
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "malware":
		return runLocalMalwareScan(rest)
	case "threat":
		return runLocalThreatScan(rest)
	case "security":
		return runLocalCombinedSecurityScan(rest)
	default:
		return &exitError{code: exitUsage, msg: fmt.Sprintf("unknown scan security subcommand %q", sub)}
	}
}

func loadYARARulesFile(path string) ([]malware.Rule, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules file: %w", err)
	}
	return malware.ParseRules(string(raw))
}

func loadIndicatorFeedFile(path string) ([]threatioc.IndicatorEntry, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read indicators file: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var entries []threatioc.IndicatorEntry
		if err := json.Unmarshal([]byte(trimmed), &entries); err != nil {
			return nil, fmt.Errorf("decode indicators JSON array: %w", err)
		}
		return entries, nil
	}
	if strings.HasPrefix(trimmed, "{") && !strings.Contains(trimmed, "\n") {
		var wrap struct {
			Indicators []threatioc.IndicatorEntry `json:"indicators"`
		}
		if err := json.Unmarshal([]byte(trimmed), &wrap); err == nil && len(wrap.Indicators) > 0 {
			return wrap.Indicators, nil
		}
	}
	var entries []threatioc.IndicatorEntry
	for i, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e threatioc.IndicatorEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("decode indicator line %d: %w", i+1, err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func shouldFailSecurity(failOn string, severities []string) bool {
	want := severityRank(failOn)
	if want == 0 {
		return false
	}
	for _, s := range severities {
		if severityRank(s) >= want {
			return true
		}
	}
	return false
}

func runLocalMalwareScan(args []string) error {
	fs := flag.NewFlagSet("scan malware", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "optional YARA rule file")
	asJSON := fs.Bool("json", false, "output JSON")
	noEICAR := fs.Bool("no-eicar", false, "disable built-in benign EICAR marker check")
	failOn := fs.String("fail-on", "", "exit non-zero on findings at or above severity (CRITICAL|HIGH|MEDIUM|LOW)")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	rules, err := loadYARARulesFile(*rulesPath)
	if err != nil {
		return err
	}
	out, err := malware.ScanDir(target, malware.ScanOptions{
		Rules:        rules,
		IncludeEICAR: !*noEICAR,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else {
		fmt.Printf("Malware scan: %d files scanned (%d bytes), %d findings\n", out.ScannedFiles, out.ScannedBytes, len(out.Findings))
		for _, f := range out.Findings {
			fmt.Printf("  [%s] %s %s (%s)\n", f.Severity, f.RuleID, f.FilePath, f.MatchSummary)
		}
	}
	sevs := make([]string, 0, len(out.Findings))
	for _, f := range out.Findings {
		sevs = append(sevs, f.Severity)
	}
	if shouldFailSecurity(*failOn, sevs) {
		return &exitError{code: 5, msg: fmt.Sprintf("malware findings met fail-on=%s", strings.ToUpper(*failOn))}
	}
	return nil
}

func runLocalThreatScan(args []string) error {
	fs := flag.NewFlagSet("scan threat", flag.ContinueOnError)
	indPath := fs.String("indicators", "", "path to JSON or JSONL threat indicator feed")
	asJSON := fs.Bool("json", false, "output JSON")
	failOn := fs.String("fail-on", "", "exit non-zero on non-stale matches at or above severity")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	entries, err := loadIndicatorFeedFile(*indPath)
	if err != nil {
		return err
	}
	extracted, err := threatioc.ExtractDir(target)
	if err != nil {
		return err
	}
	matches := threatioc.Match(extracted, entries, time.Now().UTC())
	if matches == nil {
		matches = []threatioc.MatchRecord{}
	}
	staleCount := 0
	for _, m := range matches {
		if m.Stale {
			staleCount++
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"schema":          "parcelot.threat.scan.v1",
			"extracted_count": len(extracted),
			"match_count":     len(matches),
			"stale_count":     staleCount,
			"matches":         matches,
		}); err != nil {
			return err
		}
	} else {
		fmt.Printf("Threat scan: %d indicators extracted, %d matches (%d stale)\n", len(extracted), len(matches), staleCount)
		for _, m := range matches {
			flag := ""
			if m.Stale {
				flag = " [STALE]"
			}
			fmt.Printf("  [%s]%s %s:%s %s:%d (%s)\n", m.Severity, flag, m.Type, m.Value, m.FilePath, m.LineNumber, m.FeedName)
		}
	}
	var sevs []string
	for _, m := range matches {
		if !m.Stale {
			sevs = append(sevs, m.Severity)
		}
	}
	if shouldFailSecurity(*failOn, sevs) {
		return &exitError{code: 5, msg: fmt.Sprintf("threat indicator matches met fail-on=%s", strings.ToUpper(*failOn))}
	}
	return nil
}

func runLocalCombinedSecurityScan(args []string) error {
	fs := flag.NewFlagSet("scan security", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "optional YARA rule file")
	indPath := fs.String("indicators", "", "optional JSON or JSONL threat indicator feed")
	asJSON := fs.Bool("json", false, "output JSON")
	noEICAR := fs.Bool("no-eicar", false, "disable built-in benign EICAR marker check")
	failOn := fs.String("fail-on", "", "exit non-zero on findings at or above severity")
	if err := fs.Parse(args); err != nil {
		return &exitError{code: exitUsage, msg: err.Error()}
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	rules, err := loadYARARulesFile(*rulesPath)
	if err != nil {
		return err
	}
	entries, err := loadIndicatorFeedFile(*indPath)
	if err != nil {
		return err
	}
	malOut, err := malware.ScanDir(target, malware.ScanOptions{
		Rules:        rules,
		IncludeEICAR: !*noEICAR,
	})
	if err != nil {
		return err
	}
	extracted, err := threatioc.ExtractDir(target)
	if err != nil {
		return err
	}
	matches := threatioc.Match(extracted, entries, time.Now().UTC())
	if matches == nil {
		matches = []threatioc.MatchRecord{}
	}
	staleCount := 0
	for _, m := range matches {
		if m.Stale {
			staleCount++
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"schema":           "parcelot.security.scan.v1",
			"target":           target,
			"malware":          malOut,
			"threat_matches":   matches,
			"threat_stale":     staleCount,
			"total_detections": len(malOut.Findings) + len(matches),
		}); err != nil {
			return err
		}
	} else {
		fmt.Printf("Security scan (%s): %d malware findings, %d threat matches (%d stale)\n", target, len(malOut.Findings), len(matches), staleCount)
		for _, f := range malOut.Findings {
			fmt.Printf("  [MALWARE %s] %s %s\n", f.Severity, f.RuleID, f.FilePath)
		}
		for _, m := range matches {
			flag := ""
			if m.Stale {
				flag = " [STALE]"
			}
			fmt.Printf("  [THREAT %s]%s %s:%s %s:%d\n", m.Severity, flag, m.Type, m.Value, m.FilePath, m.LineNumber)
		}
	}
	var sevs []string
	for _, f := range malOut.Findings {
		sevs = append(sevs, f.Severity)
	}
	for _, m := range matches {
		if !m.Stale {
			sevs = append(sevs, m.Severity)
		}
	}
	if shouldFailSecurity(*failOn, sevs) {
		return &exitError{code: 5, msg: fmt.Sprintf("security findings met fail-on=%s", strings.ToUpper(*failOn))}
	}
	return nil
}
