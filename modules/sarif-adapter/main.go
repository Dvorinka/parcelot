// Command sarif-adapter is an optional parcelot.module.v1 scanner module that
// reads precomputed *.sarif / *.sarif.json files from <input-dir> inside the
// rootless scan-worker sandbox and emits parcelot.module.output.v1 JSON.
//
// It uses the Go standard library only, performs zero network calls, makes no
// filesystem writes, and bounds file reads to 4 MiB per document.
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	outputSchema  = "parcelot.module.output.v1"
	maxSARIFBytes = 4 << 20
)

type packageRecord struct {
	Ecosystem        string   `json:"ecosystem"`
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	PURL             string   `json:"purl"`
	SourcePath       string   `json:"source_path"`
	SourceType       string   `json:"source_type"`
	DependencyGroups []string `json:"dependency_groups"`
}

type findingRecord struct {
	ID                 string         `json:"id"`
	Aliases            []string       `json:"aliases"`
	Summary            string         `json:"summary"`
	Severity           string         `json:"severity"`
	SeveritySource     string         `json:"severity_source"`
	Published          string         `json:"published"`
	Modified           string         `json:"modified"`
	FixedVersions      []string       `json:"fixed_versions"`
	GroupIDs           []string       `json:"group_ids"`
	Called             *bool          `json:"called"`
	Reachability       string         `json:"reachability"`
	ReachabilitySource string         `json:"reachability_source"`
	AffectedRanges     []any          `json:"affected_ranges"`
	RangeEvaluation    string         `json:"range_evaluation"`
	PackagePURL        string         `json:"package_purl"`
	PackageName        string         `json:"package_name"`
	PackageVersion     string         `json:"package_version"`
	Ecosystem          string         `json:"ecosystem"`
	SourcePath         string         `json:"source_path"`
	FindingKind        string         `json:"finding_kind"`
	ReachabilityTier   string         `json:"reachability_tier"`
	SourceProvenance   map[string]any `json:"source_provenance"`
}

type output struct {
	Schema    string          `json:"schema"`
	Packages  []packageRecord `json:"packages"`
	Findings  []findingRecord `json:"findings"`
	Warnings  []string        `json:"warnings"`
	Truncated bool            `json:"truncated"`
}

type sarifDoc struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name            string `json:"name"`
			Version         string `json:"version"`
			SemanticVersion string `json:"semanticVersion"`
		} `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	Properties map[string]any `json:"properties"`
}

func mapSeverity(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return "HIGH"
	case "warning":
		return "MEDIUM"
	case "note":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

func classifyKind(driver, vulnID string) string {
	d := strings.ToLower(driver)
	switch {
	case strings.Contains(d, "semgrep") || strings.Contains(d, "opengrep"):
		return "sast"
	case strings.Contains(d, "gitleaks"):
		return "secret"
	case strings.Contains(d, "checkov") || strings.Contains(d, "tfsec"):
		return "iac"
	case strings.Contains(d, "zap") || strings.Contains(d, "nuclei"):
		return "misconfiguration"
	case vulnID != "":
		return "dependency_vulnerability"
	default:
		return "package_risk"
	}
}

func propString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func scanDir(root string) (output, error) {
	out := output{
		Schema:   outputSchema,
		Packages: []packageRecord{},
		Findings: []findingRecord{},
		Warnings: []string{},
	}
	var files []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		lower := strings.ToLower(entry.Name())
		if strings.HasSuffix(lower, ".sarif") || strings.HasSuffix(lower, ".sarif.json") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	sort.Strings(files)
	seenPkgs := map[string]bool{}
	for _, fullPath := range files {
		info, err := os.Stat(fullPath)
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("stat %s: %v", filepath.Base(fullPath), err))
			continue
		}
		if info.Size() > maxSARIFBytes {
			out.Warnings = append(out.Warnings, fmt.Sprintf("skipped %s: exceeds %d bytes", filepath.Base(fullPath), maxSARIFBytes))
			continue
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return out, err
		}
		var doc sarifDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return out, fmt.Errorf("parse %s: %w", filepath.Base(fullPath), err)
		}
		if doc.Version != "2.1.0" {
			return out, fmt.Errorf("%s: unsupported SARIF version %q", filepath.Base(fullPath), doc.Version)
		}
		relReport, _ := filepath.Rel(root, fullPath)
		relReport = filepath.ToSlash(relReport)
		for _, run := range doc.Runs {
			engine := strings.TrimSpace(run.Tool.Driver.Name)
			if engine == "" {
				engine = "unknown"
			}
			version := strings.TrimSpace(run.Tool.Driver.Version)
			if version == "" {
				version = strings.TrimSpace(run.Tool.Driver.SemanticVersion)
			}
			for _, res := range run.Results {
				src := relReport
				if len(res.Locations) > 0 && strings.TrimSpace(res.Locations[0].PhysicalLocation.ArtifactLocation.URI) != "" {
					src = filepath.ToSlash(strings.TrimSpace(res.Locations[0].PhysicalLocation.ArtifactLocation.URI))
				}
				vulnID := propString(res.Properties, "vulnerability_id")
				purl := propString(res.Properties, "package_purl")
				imageDigest := propString(res.Properties, "image_digest")
				id := vulnID
				if id == "" {
					id = strings.TrimSpace(res.RuleID)
				}
				if id == "" {
					id = "SARIF-UNKNOWN"
				}
				slug := strings.ToLower(strings.ReplaceAll(engine, " ", "-"))
				if purl == "" {
					purl = "pkg:generic/sarif-" + slug + "@0.0.0"
				}
				eco, name, ver := "generic", "sarif-"+slug, "0.0.0"
				if strings.HasPrefix(purl, "pkg:") {
					rest := strings.TrimPrefix(purl, "pkg:")
					if slash := strings.IndexByte(rest, '/'); slash > 0 {
						eco = rest[:slash]
						nv := rest[slash+1:]
						if at := strings.LastIndexByte(nv, '@'); at > 0 {
							name = nv[:at]
							ver = nv[at+1:]
						} else {
							name = nv
						}
					}
				}
				pkgKey := purl + "\x00" + src
				if !seenPkgs[pkgKey] {
					seenPkgs[pkgKey] = true
					out.Packages = append(out.Packages, packageRecord{
						Ecosystem: eco, Name: name, Version: ver, PURL: purl,
						SourcePath: src, SourceType: "sarif", DependencyGroups: []string{},
					})
				}
				prov := map[string]any{
					"engine_name":    engine,
					"engine_version": version,
					"rule_id":        strings.TrimSpace(res.RuleID),
					"report_path":    relReport,
				}
				if purl != "" {
					prov["package_purl"] = purl
				}
				if vulnID != "" {
					prov["vulnerability_id"] = vulnID
				}
				if imageDigest != "" {
					prov["image_digest"] = imageDigest
				}
				summary := strings.TrimSpace(res.Message.Text)
				if summary == "" {
					summary = fmt.Sprintf("%s reported %s", engine, id)
				}
				out.Findings = append(out.Findings, findingRecord{
					ID:               id,
					Aliases:          []string{},
					Summary:          summary,
					Severity:         mapSeverity(res.Level),
					SeveritySource:   "sarif",
					FixedVersions:    []string{},
					GroupIDs:         []string{},
					Reachability:     "unknown",
					AffectedRanges:   []any{},
					RangeEvaluation:  "unaudited_no_range_evidence",
					PackagePURL:      purl,
					PackageName:      name,
					PackageVersion:   ver,
					Ecosystem:        eco,
					SourcePath:       src,
					FindingKind:      classifyKind(engine, vulnID),
					ReachabilityTier: "unknown",
					SourceProvenance: prov,
				})
			}
		}
	}
	return out, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: sarif-adapter <input-dir>")
		os.Exit(2)
	}
	out, err := scanDir(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "sarif-adapter:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, "encode output:", err)
		os.Exit(1)
	}
}
