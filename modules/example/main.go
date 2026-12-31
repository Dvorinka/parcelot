// Command example is Parcelot's reference parcelot.module.v1 scanner module.
//
// It is a deliberately simple, deterministic fixture scanner: it walks the
// input repository and reports one MEDIUM finding for files containing the
// literal marker "PARCELOT_EXAMPLE_FIXTURE_FINDING". The marker is a test
// fixture, not a real vulnerability claim. The module prints
// parcelot.module.output.v1 JSON to stdout and performs no network or host
// writes.
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	outputSchema = "parcelot.module.output.v1"
	marker       = "PARCELOT_EXAMPLE_FIXTURE_FINDING"
	moduleID     = "example-fixture-scanner"
	maxFileBytes = 1 << 20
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

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: example <input-dir>")
		os.Exit(2)
	}
	out := output{Schema: outputSchema, Packages: []packageRecord{}, Findings: []findingRecord{}, Warnings: []string{}}
	root := os.Args[1]
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > maxFileBytes {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if !strings.Contains(string(data), marker) {
			return nil
		}
		purl := "pkg:generic/example-fixture@1.0.0"
		out.Packages = append(out.Packages, packageRecord{
			Ecosystem: "generic", Name: "example-fixture", Version: "1.0.0", PURL: purl,
			SourcePath: rel, SourceType: "file", DependencyGroups: []string{},
		})
		out.Findings = append(out.Findings, findingRecord{
			ID: "MOD-EXAMPLE-001", Aliases: []string{},
			Summary:  "Reference module detected the fixture marker in " + rel,
			Severity: "MEDIUM", SeveritySource: "", Published: "", Modified: "",
			FixedVersions: []string{}, GroupIDs: []string{}, Called: nil,
			Reachability: "unknown", ReachabilitySource: "", AffectedRanges: []any{},
			RangeEvaluation: "unaudited_no_range_evidence",
			PackagePURL:     purl, PackageName: "example-fixture", PackageVersion: "1.0.0",
			Ecosystem: "generic", SourcePath: rel, FindingKind: "package_risk",
			ReachabilityTier: "dependency", SourceProvenance: map[string]any{"marker": marker},
		})
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan input:", err)
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, "encode output:", err)
		os.Exit(1)
	}
}
