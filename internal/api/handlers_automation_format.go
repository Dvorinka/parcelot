package api

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/dvorinka/parcelot/internal/github"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/store"
)

// splitByInstalledMajor groups findings by the semver major of the installed
// version, in first-seen order. Non-semver versions form their own group.
func splitByInstalledMajor(findings []store.PortfolioFinding) [][]store.PortfolioFinding {
	index := map[string]int{}
	var groups [][]store.PortfolioFinding
	for _, f := range findings {
		m := remediation.InstalledMajor(f.PackageVersion)
		i, ok := index[m]
		if !ok {
			i = len(groups)
			index[m] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], f)
	}
	return groups
}

// installedMajors lists the distinct semver majors findings were reported at.
func installedMajors(findings []store.PortfolioFinding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if m := remediation.InstalledMajor(f.PackageVersion); m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

func summarizeFindingsGroup(findings []store.PortfolioFinding, fallbackIDs []string) ([]string, []string, string, bool) {
	vulnSet := map[string]bool{}
	fpSet := map[string]bool{}
	maxSev := "LOW"
	maxRank := 0
	hasKEV := false
	for _, f := range findings {
		if f.VulnerabilityID != "" {
			vulnSet[f.VulnerabilityID] = true
		}
		if f.Fingerprint != "" {
			fpSet[f.Fingerprint] = true
		}
		norm := intel.NormalizeSeverity(f.Severity)
		if r := automationSeverityRank(norm); r > maxRank {
			maxRank = r
			maxSev = norm
		}
		if f.KEVExploited {
			hasKEV = true
		}
	}
	if len(vulnSet) == 0 {
		for _, id := range fallbackIDs {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				vulnSet[trimmed] = true
			}
		}
	}
	vulnIDs := make([]string, 0, len(vulnSet))
	for id := range vulnSet {
		vulnIDs = append(vulnIDs, id)
	}
	sort.Strings(vulnIDs)
	fps := make([]string, 0, len(fpSet))
	for fp := range fpSet {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	if maxRank == 0 {
		maxSev = "HIGH"
	}
	return vulnIDs, fps, maxSev, hasKEV
}

func bestTargetForFindings(findings []store.PortfolioFinding) string {
	byPkg := map[string][][]string{}
	curByPkg := map[string]string{}
	for _, f := range findings {
		byPkg[f.PackageName] = append(byPkg[f.PackageName], f.FixedVersions)
		curByPkg[f.PackageName] = f.PackageVersion
	}
	if len(byPkg) != 1 {
		return ""
	}
	for pkg, perFinding := range byPkg {
		return remediation.SelectSafeFixedVersionForGroup(curByPkg[pkg], perFinding)
	}
	return ""
}

func buildAutomationLabels(base []string, maxSev string, hasKEV bool) []string {
	out := make([]string, 0, len(base)+2)
	seen := map[string]bool{}
	add := func(l string) {
		trimmed := strings.TrimSpace(l)
		if trimmed != "" && !seen[strings.ToLower(trimmed)] {
			seen[strings.ToLower(trimmed)] = true
			out = append(out, trimmed)
		}
	}
	for _, l := range base {
		add(l)
	}
	add("parcelot")
	add(severityLabelName(maxSev))
	if hasKEV {
		add("kev")
	}
	return out
}

func ensureRepositoryLabels(ctx context.Context, client *github.Client, owner, repo string, labels []string) {
	colors := map[string]string{
		"parcelot":          "0c0c0d",
		"security":          "b60205",
		"dependencies":      "0366d6",
		"kev":               "d93f0b",
		"severity:critical": "b60205",
		"severity:high":     "d93f0b",
		"severity:medium":   "fbca04",
		"severity:low":      "0e8a16",
	}
	for _, lbl := range labels {
		color := colors[strings.ToLower(lbl)]
		if color == "" {
			color = "5319e7"
		}
		_ = client.EnsureLabel(ctx, owner, repo, lbl, color, "Managed by Parcelot")
	}
}

func appendFindingsMarkdownTable(b *strings.Builder, findings []store.PortfolioFinding) {
	if len(findings) == 0 {
		b.WriteString("Targeted remediation requested via Parcelot operator.\n")
		return
	}
	b.WriteString("| Advisory | Package | Severity | Intelligence | Summary |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, f := range findings {
		sig := "-"
		if f.KEVExploited {
			sig = "**CISA KEV**"
		} else if f.MaxEPSS != nil {
			sig = fmt.Sprintf("EPSS %.1f%%", *f.MaxEPSS*100)
		}
		summary := strings.ToValidUTF8(strings.ReplaceAll(strings.TrimSpace(f.Summary), "|", "\\|"), "")
		if len(summary) > 120 {
			end := 117
			for end > 0 && !utf8.ValidString(summary[:end]) {
				end--
			}
			summary = summary[:end] + "..."
		}
		fmt.Fprintf(b, "| [`%s`](https://osv.dev/vulnerability/%s) | `%s` | `%s` | %s | %s |\n",
			f.VulnerabilityID, f.VulnerabilityID, f.PackageName, intel.NormalizeSeverity(f.Severity), sig, summary)
	}
}

func appendFixSuggestionBullet(b *strings.Builder, s remediation.FixSuggestion, prefix string) {
	if prefix != "" {
		b.WriteString(prefix)
	}
	summary := strings.TrimSpace(s.Summary)
	if summary == "" {
		summary = fmt.Sprintf("Upgrade `%s` to `%s` and run your package manager.", s.PackageName, s.TargetVersion)
	}
	b.WriteString(summary)
	if lines := s.CommandLines(); len(lines) > 0 {
		if !strings.HasSuffix(summary, ":") {
			b.WriteString(" Run:")
		}
		b.WriteString(" `")
		b.WriteString(strings.Join(lines, " && "))
		b.WriteString("`")
	}
	b.WriteString("\n")
}

func appendPRFixSuggestion(b *strings.Builder, pkg, ecosystem, sourcePath, manifestPath, currentVer, targetVer string) {
	b.WriteString("\n### Suggested Remediation\n\n")
	if currentVer != "" {
		fmt.Fprintf(b, "- **Applied in this PR:** `%s` in `%s` moves from `%s` to `%s`.\n", pkg, manifestPath, currentVer, targetVer)
	} else {
		fmt.Fprintf(b, "- **Applied in this PR:** `%s` in `%s` moves to `%s`.\n", pkg, manifestPath, targetVer)
	}
	sug := remediation.SuggestFix(ecosystem, sourcePath, pkg, currentVer, targetVer)
	appendFixSuggestionBullet(b, sug, "- **After merging:** ")
	if sug.TargetVersion != "" {
		b.WriteString("- **Verify:** run the project's tests and CI, then confirm the next Parcelot scan clears the advisory.\n")
	}
}

func appendGroupedPRFixSuggestions(b *strings.Builder, patched []GroupedPRPatchResult) {
	b.WriteString("\n### Suggested Remediation\n\n")
	const maxListed = 30
	limit := len(patched)
	if limit > maxListed {
		limit = maxListed
	}
	for _, p := range patched[:limit] {
		sug := remediation.SuggestFix(p.Ecosystem, p.SourcePath, p.PackageName, p.CurrentVersion, p.TargetVersion)
		label := fmt.Sprintf("**`%s`** (`%s`, `%s`): ", p.PackageName, p.ManifestPath, p.SourcePath)
		appendFixSuggestionBullet(b, sug, "- "+label)
	}
	if len(patched) > limit {
		fmt.Fprintf(b, "- *%d more packages were patched; open each manifest diff for the exact version bumps.*\n", len(patched)-limit)
	}
	b.WriteString("- **Verify:** regenerate any stale lockfiles listed above, run the tests and CI, then confirm the next Parcelot scan clears the advisories.\n")
}

func appendIssueFixSuggestions(b *strings.Builder, findings []store.PortfolioFinding) {
	type key struct {
		eco string
		pkg string
		src string
	}
	type group struct {
		sample       store.PortfolioFinding
		fixedByIssue [][]string
	}
	groups := map[key]*group{}
	var order []key
	for _, f := range findings {
		k := key{eco: f.Ecosystem, pkg: strings.ToLower(f.PackageName), src: f.SourcePath}
		g, ok := groups[k]
		if !ok {
			g = &group{sample: f}
			groups[k] = g
			order = append(order, k)
		}
		g.fixedByIssue = append(g.fixedByIssue, f.FixedVersions)
	}
	b.WriteString("\n### Suggested Remediation\n\n")
	const maxListed = 25
	listed := 0
	for _, k := range order {
		if listed >= maxListed {
			break
		}
		g := groups[k]
		target := remediation.SelectSafeFixedVersionForGroup(g.sample.PackageVersion, g.fixedByIssue)
		sug := remediation.SuggestFix(g.sample.Ecosystem, g.sample.SourcePath, g.sample.PackageName, g.sample.PackageVersion, target)
		label := fmt.Sprintf("**`%s`** (`%s`, `%s`): ", g.sample.PackageName, g.sample.Ecosystem, g.sample.SourcePath)
		appendFixSuggestionBullet(b, sug, "- "+label)
		listed++
	}
	if len(order) > listed {
		fmt.Fprintf(b, "- *%d more package groups are listed in the table above.*\n", len(order)-listed)
	}
}

func buildSecurityPRBody(publicURL string, project store.Project, pkg, ecosystem, currentVer, targetVer, patchPath, sourcePath, note, dedupKey string, findings []store.PortfolioFinding, fixSuggestions bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- parcelot:pr-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "## Parcelot Security Update: `%s` -> `%s`\n\n", pkg, targetVer)
	fmt.Fprintf(&b, "- **Repository:** `%s`\n", project.RepoFullName)
	fmt.Fprintf(&b, "- **Manifest modified:** `%s`\n", patchPath)
	if currentVer != "" {
		fmt.Fprintf(&b, "- **Detected version:** `%s`\n", currentVer)
	}
	fmt.Fprintf(&b, "- **Target version:** `%s`\n", targetVer)
	if note != "" {
		fmt.Fprintf(&b, "- **Change summary:** %s\n", note)
	}
	if publicURL != "" {
		fmt.Fprintf(&b, "- **Parcelot Project:** %s/projects/%s\n", strings.TrimRight(publicURL, "/"), project.ID)
	}
	b.WriteString("\n### Addressed Vulnerabilities\n\n")
	appendFindingsMarkdownTable(&b, findings)
	if fixSuggestions {
		appendPRFixSuggestion(&b, pkg, ecosystem, sourcePath, patchPath, currentVer, targetVer)
	}
	appendPRCommandsFooter(&b)
	b.WriteString("\n---\n*Opened by Parcelot security automation (`automerge` is permanently disabled by policy).*")
	return b.String()
}

func appendPRCommandsFooter(b *strings.Builder) {
	b.WriteString(`
<details>
<summary>Parcelot commands and options</summary>

You can trigger Parcelot actions by commenting on this PR (repository write access required):
- ` + "`@parcelot rebase`" + ` will rebase/recreate this PR against the base branch
- ` + "`@parcelot close`" + ` will close this PR and delete the branch
- ` + "`@parcelot ignore`" + ` (maintain access) will defer the tracked advisories for 90 days as OpenVEX ` + "`affected`" + ` (risk accepted) and close this PR

</details>
`)
}

func bestEffortDeleteSecurityBranch(ctx context.Context, client *github.Client, owner, repo, branchName string) {
	if parcelotManagedBranch(branchName) {
		_ = client.DeleteRef(ctx, owner, repo, "heads/"+branchName)
	}
}

func buildGroupedSecurityPRBody(
	publicURL string,
	project store.Project,
	label, dedupKey string,
	patched []GroupedPRPatchResult,
	skipped []GroupedPRSkipResult,
	findings []store.PortfolioFinding,
	fixSuggestions bool,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- parcelot:pr-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "## Parcelot Grouped Security Update: `%s` (%d packages)\n\n", label, len(patched))
	fmt.Fprintf(&b, "- **Repository:** `%s`\n", project.RepoFullName)
	if publicURL != "" {
		fmt.Fprintf(&b, "- **Parcelot Project:** %s/projects/%s\n", strings.TrimRight(publicURL, "/"), project.ID)
	}
	b.WriteString("\n### Updated Packages\n\n")
	b.WriteString("| Package | Manifest | Upgrade | Notes |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, p := range patched {
		from := p.CurrentVersion
		if from == "" {
			from = "?"
		}
		fmt.Fprintf(&b, "| `%s` (%s) | `%s` | `%s` → `%s` | %s |\n",
			p.PackageName, p.Ecosystem, p.ManifestPath, from, p.TargetVersion, strings.ReplaceAll(p.Note, "|", "\\|"))
	}
	b.WriteString("\n### Addressed Vulnerabilities\n\n")
	appendFindingsMarkdownTable(&b, findings)
	if len(skipped) > 0 {
		b.WriteString("\n### Skipped Packages (Requires Lockfile Update or Issue Tracking)\n\n")
		for _, s := range skipped {
			fmt.Fprintf(&b, "- `%s` (`%s`): %s\n", s.PackageName, s.SourcePath, s.Reason)
		}
	}
	if fixSuggestions {
		appendGroupedPRFixSuggestions(&b, patched)
	}
	appendPRCommandsFooter(&b)
	b.WriteString("\n---\n*Opened by Parcelot security automation (`automerge` is permanently disabled by policy).*")
	return b.String()
}

func buildSecurityIssueBody(publicURL string, project store.Project, dedupKey string, findings []store.PortfolioFinding, fixSuggestions bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- parcelot:issue-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "## Parcelot Security Advisories for `%s`\n\n", project.RepoFullName)
	if publicURL != "" {
		fmt.Fprintf(&b, "View full provenance, VEX triage, and remediation orchestration in [Parcelot](%s/vulnerabilities?project=%s).\n\n",
			strings.TrimRight(publicURL, "/"), project.ID)
	}
	b.WriteString("| Severity | Advisory | Package | Fixed Version | Source | Intelligence |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	limit := len(findings)
	if limit > 50 {
		limit = 50
	}
	for _, f := range findings[:limit] {
		fix := remediation.SelectSafeFixedVersion(f.PackageVersion, f.FixedVersions)
		if fix == "" {
			fix = "none reported"
		}
		sig := "-"
		if f.KEVExploited {
			sig = "**CISA KEV**"
		} else if f.MaxEPSS != nil {
			sig = fmt.Sprintf("EPSS %.1f%%", *f.MaxEPSS*100)
		}
		fmt.Fprintf(&b, "| `%s` | [`%s`](https://osv.dev/vulnerability/%s) | `%s@%s` (%s) | `%s` | `%s` | %s |\n",
			intel.NormalizeSeverity(f.Severity), f.VulnerabilityID, f.VulnerabilityID,
			f.PackageName, f.PackageVersion, f.Ecosystem, fix, f.SourcePath, sig)
	}
	if len(findings) > limit {
		fmt.Fprintf(&b, "\n*Showing top %d of %d matching findings.*\n", limit, len(findings))
	}
	if fixSuggestions {
		appendIssueFixSuggestions(&b, findings)
	}
	b.WriteString("\n### Lifecycle\n- Parcelot keeps this issue updated idempotently and will **auto-close** it with verification evidence once a subsequent scan confirms these findings are resolved.\n")
	return b.String()
}
