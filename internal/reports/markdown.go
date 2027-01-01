package reports

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ProjectReportMarkdown renders a deterministic human-readable companion to
// the JSON evidence bundle. Untrusted values are neutralized so they cannot
// inject headings, HTML, table cells, or link structure.
func ProjectReportMarkdown(report ProjectReport) ([]byte, error) {
	var buf bytes.Buffer
	projectName := SafeMarkdownInline(report.Project.Name)
	if projectName == "" {
		projectName = SafeMarkdownInline(report.Project.Slug)
	}
	fmt.Fprintf(&buf, "# Parcelot project report: %s\n\n", projectName)
	narrative := []string{
		"This report describes recorded scan and assessment evidence only. An empty finding list does not prove the absence of vulnerabilities.",
		"Evidence quality reflects proof strength, not risk. Verify findings against the current dependency inventory before making remediation or compliance decisions.",
	}
	if err := GuardNarrative(strings.Join(narrative, " ")); err != nil {
		return nil, err
	}
	for _, line := range narrative {
		fmt.Fprintf(&buf, "> %s\n", line)
	}
	buf.WriteString("\n")

	rows := [][2]string{
		{"Schema", report.Schema},
		{"Generated", report.GeneratedAt.UTC().Format(time.RFC3339)},
		{"Project", SafeMarkdownInline(report.Project.RepoFullName)},
		{"Default branch", SafeMarkdownInline(report.Project.DefaultBranch)},
		{"Repository status", SafeMarkdownInline(report.Project.Status)},
	}
	if report.IntelligenceSnapshot != nil {
		rows = append(rows, [2]string{"Intelligence snapshot", SafeMarkdownInline(report.IntelligenceSnapshot.SnapshotID)})
	}
	if report.LatestSnapshot != nil {
		rows = append(rows,
			[2]string{"Snapshot commit", SafeMarkdownInline(report.LatestSnapshot.CommitSHA)},
			[2]string{"Snapshot complete", fmt.Sprintf("%t", !report.LatestSnapshot.Truncated)},
		)
	}
	if report.DependencyScan != nil {
		rows = append(rows,
			[2]string{"Dependency scan", SafeMarkdownInline(report.DependencyScan.ScanRequestID.String())},
			[2]string{"Scanner", SafeMarkdownInline(strings.TrimSpace(report.DependencyScan.EngineName + " " + report.DependencyScan.EngineVersion))},
			[2]string{"Normalized SHA-256", SafeMarkdownInline(report.DependencyScan.NormalizedSHA256)},
			[2]string{"Scan complete", fmt.Sprintf("%t", !report.DependencyScan.Truncated)},
		)
	} else {
		rows = append(rows, [2]string{"Dependency scan", "not scanned"})
	}
	buf.WriteString("## Scan context\n\n| Field | Value |\n| --- | --- |\n")
	for _, row := range rows {
		fmt.Fprintf(&buf, "| %s | %s |\n", SafeMarkdownInline(row[0]), SafeMarkdownInline(row[1]))
	}

	if len(report.LicenseEvidence) > 0 {
		licenses := make([]string, 0, len(report.LicenseEvidence))
		for license := range report.LicenseEvidence {
			licenses = append(licenses, license)
		}
		sort.Strings(licenses)
		buf.WriteString("\n## License evidence\n\n| License | Packages | Category | Risk | Legal review | Rationale |\n| --- | ---: | --- | --- | --- | --- |\n")
		for _, license := range licenses {
			ev := report.LicenseEvidence[license]
			fmt.Fprintf(&buf, "| %s | %d | %s | %s | %s | %s |\n",
				SafeMarkdownInline(license), report.LicenseCounts[license],
				SafeMarkdownInline(ev.Category), SafeMarkdownInline(ev.Risk),
				SafeMarkdownInline(ev.LegalReview), SafeMarkdownInline(ev.Rationale))
		}
		buf.WriteString("\nLicense evidence is technical metadata, not legal advice.\n")
	}

	buf.WriteString("\n## Summary\n\n| Metric | Count |\n| --- | ---: |\n")
	summaryRows := [][2]string{
		{"Scanned", fmt.Sprintf("%t", report.Summary.Scanned)},
		{"Total findings", fmt.Sprintf("%d", report.Summary.TotalFindings)},
		{"Assessed findings", fmt.Sprintf("%d", report.Summary.AssessedFindings)},
		{"Unassessed findings", fmt.Sprintf("%d", report.Summary.UnassessedFindings)},
		{"KEV-exploited findings", fmt.Sprintf("%d", report.Summary.KEVExploitedFindings)},
		{"Critical", fmt.Sprintf("%d", report.Summary.Severity.Critical)},
		{"High", fmt.Sprintf("%d", report.Summary.Severity.High)},
		{"Medium", fmt.Sprintf("%d", report.Summary.Severity.Medium)},
		{"Low", fmt.Sprintf("%d", report.Summary.Severity.Low)},
		{"Unknown", fmt.Sprintf("%d", report.Summary.Severity.Unknown)},
	}
	for _, row := range summaryRows {
		fmt.Fprintf(&buf, "| %s | %s |\n", SafeMarkdownInline(row[0]), SafeMarkdownInline(row[1]))
	}

	qualityCounts := map[string]int{}
	for _, f := range report.Findings {
		qualityCounts[f.EvidenceQuality.Verification]++
	}
	if len(report.Findings) > 0 {
		keys := make([]string, 0, len(qualityCounts))
		for key := range qualityCounts {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buf.WriteString("\n## Evidence quality distribution\n\n| Verification | Findings |\n| --- | ---: |\n")
		for _, key := range keys {
			fmt.Fprintf(&buf, "| %s | %d |\n", SafeMarkdownInline(key), qualityCounts[key])
		}
		buf.WriteString("\nEvidence grades: L1 scanner report; L2 independent corroboration; L3 multiple checks; L4 range confirmation, mirror corroboration, and reachable code evidence. `contested` means an independent range check disagrees with the advisory identifier.\n")
	}

	buf.WriteString("\n## Findings\n\n")
	if len(report.Findings) == 0 {
		buf.WriteString("No findings are recorded in the selected scan evidence. This is not a statement that the project has no vulnerabilities.\n")
	} else {
		buf.WriteString("| Vulnerability | Severity | Package | Evidence | VEX | Fixed in | Counterevidence |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range report.Findings {
			vex := ""
			if f.Assessment != nil {
				vex = SafeMarkdownInline(f.Assessment.State)
			}
			link := SafeMarkdownURL("https://osv.dev/vulnerability/" + f.VulnerabilityID)
			idCell := SafeMarkdownInline(f.VulnerabilityID)
			if link != "" {
				idCell = "[" + SafeMarkdownInline(f.VulnerabilityID) + "](" + link + ")"
			}
			fmt.Fprintf(&buf, "| %s | %s | %s | %s | %s | %s | %s |\n",
				idCell,
				SafeMarkdownInline(f.Severity),
				SafeMarkdownInline(f.PackageName+"@"+f.PackageVersion),
				SafeMarkdownInline(fmt.Sprintf("L%d %s", f.EvidenceQuality.Grade, f.EvidenceQuality.Verification)),
				vex,
				SafeMarkdownInline(strings.Join(f.FixedVersions, ", ")),
				SafeMarkdownInline(strings.Join(f.EvidenceQuality.Counterevidence, "; ")),
			)
		}
		buf.WriteString("\n### Finding evidence notes\n\n")
		for _, f := range report.Findings {
			fmt.Fprintf(&buf, "- **%s** — %s", SafeMarkdownInline(f.VulnerabilityID), SafeMarkdownInline(f.EvidenceQuality.Rationale))
			if f.Summary != "" {
				fmt.Fprintf(&buf, " Advisory summary: %s", SafeMarkdownInline(f.Summary))
			}
			if len(f.EvidenceQuality.Gaps) > 0 {
				fmt.Fprintf(&buf, " Open gaps: %s", SafeMarkdownInline(strings.Join(f.EvidenceQuality.Gaps, "; ")))
			}
			buf.WriteString("\n")
		}
	}

	liability := "This document is generated from Parcelot's recorded evidence. It does not replace independent security review or contractual compliance certification."
	if err := GuardNarrative(liability); err != nil {
		return nil, err
	}
	fmt.Fprintf(&buf, "\n---\n\n%s\n", liability)
	return buf.Bytes(), nil
}
