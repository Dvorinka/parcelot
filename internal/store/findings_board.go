package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/remediation"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

// BoardPackageGroup is the trimmed package record the Board renders. It avoids
// sending portfolio-only fields (environments, reachability, source keys) that
// the Board never reads.
type BoardPackageGroup struct {
	Key               string    `json:"key"`
	ProjectID         uuid.UUID `json:"project_id"`
	ProjectName       string    `json:"project_name"`
	Ecosystem         string    `json:"ecosystem"`
	PackageName       string    `json:"package_name"`
	PackageVersion    string    `json:"package_version"`
	SourcePath        string    `json:"source_path"`
	Exposure          string    `json:"exposure"`
	FindingCount      int       `json:"finding_count"`
	Critical          int       `json:"critical"`
	High              int       `json:"high"`
	Medium            int       `json:"medium"`
	Low               int       `json:"low"`
	Unknown           int       `json:"unknown"`
	FixableCount      int       `json:"fixable_count"`
	MaxSeverity       string    `json:"max_severity"`
	EffectiveSeverity string    `json:"effective_severity"`
	KEVExploited      bool      `json:"kev_exploited"`
	MaxEPSS           *float64  `json:"-"`
	VulnerabilityIDs  []string  `json:"vulnerability_ids"`
	SuggestedVersion  string    `json:"suggested_version"`
	CanTryPR          bool      `json:"can_try_pr"`
	PRBlocker         string    `json:"pr_blocker"`
	CanTrackIssue     bool      `json:"can_track_issue"`
	CanPlanUpdate     bool      `json:"can_plan_update"`
	OpenPRURL         string    `json:"open_pr_url"`
	OpenPRNumber      int       `json:"open_pr_number"`
	OpenIssueURL      string    `json:"open_issue_url"`
	OpenIssueNumber   int       `json:"open_issue_number"`
}

// PortfolioBoardPackages returns the Board's package groups and totals. It is
// a focused query: no portfolio-wide facet summary, no environments/reachability
// joins, exposure/open-automation/vulnerability detail resolved only for the
// paged rows, and a bounded top-N sort instead of sorting every group.
func (s *Store) PortfolioBoardPackages(ctx context.Context, orgID uuid.UUID, filter PortfolioFindingsFilter) ([]BoardPackageGroup, int, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	var orderExpr string
	switch filter.Sort {
	case "", "impact":
		orderExpr = "g.finding_count DESC, g.max_rank DESC, p.repo_full_name ASC, g.package_name ASC, g.package_version DESC, g.source_path ASC"
	default:
		return nil, 0, 0, fmt.Errorf("unsupported board package sort %q", filter.Sort)
	}

	where := "f.org_id=$1"
	args := []any{orgID}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "l.project_id", where, args)
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		where += fmt.Sprintf(" AND l.project_id=$%d", len(args))
	} else {
		where += " AND p.status = 'active' AND NOT p.hidden"
	}
	if !filter.IncludeSuppressed {
		where += ` AND f.range_evaluation NOT IN ('` + evidence.RangeNotAffectedSemver + `','` + evidence.RangeNotAffectedEcosystem + `')
			AND NOT EXISTS (
				SELECT 1 FROM finding_assessments a
				WHERE a.org_id=f.org_id AND a.project_id=l.project_id
					AND a.vulnerability_id=f.vulnerability_id AND a.package_purl=f.package_purl AND a.source_path=f.source_path
					AND a.state IN ('not_affected','fixed') AND (a.expires_at IS NULL OR a.expires_at > now())
			)`
	}
	args = append(args, limit, offset)
	limitPos := len(args) - 1
	offsetPos := len(args)

	query := `
		WITH latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		),
		scoped AS MATERIALIZED (
			SELECT
				f.id AS finding_id,
				l.project_id,
				upper(f.severity) AS severity,
				f.severity_source,
				f.fixed_versions,
				f.vulnerability_id,
				f.package_name,
				f.package_version,
				f.package_purl,
				f.scan_run_id,
				` + normalizedEcosystemSQLExpr("f.ecosystem") + ` AS ecosystem,
				f.source_path
			FROM scan_findings f
			JOIN latest l ON l.scan_run_id = f.scan_run_id
			JOIN projects p ON p.id = l.project_id
			WHERE ` + where + `
		),
		pkg_groups AS (
			SELECT
				project_id, ecosystem, package_name, package_version, source_path,
				COUNT(*)::int AS finding_count,
				COUNT(*) FILTER (WHERE severity='CRITICAL')::int AS critical,
				COUNT(*) FILTER (WHERE severity='HIGH')::int AS high,
				COUNT(*) FILTER (WHERE severity IN ('MEDIUM','MODERATE'))::int AS medium,
				COUNT(*) FILTER (WHERE severity='LOW')::int AS low,
				COUNT(*) FILTER (WHERE severity NOT IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW'))::int AS unknown,
				COUNT(*) FILTER (WHERE ` + fixAvailableSQL + `)::int AS fixable_count,
				max(CASE severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_rank
			FROM scoped
			GROUP BY project_id, ecosystem, package_name, package_version, source_path
		),
		paged AS MATERIALIZED (
			SELECT
				g.*, p.repo_full_name, p.provider, p.archived, p.private, p.status,
				COALESCE(gap.disclosure, 'auto') AS disclosure,
				(SELECT count(*)::int FROM pkg_groups) AS total_groups
			FROM pkg_groups g
			JOIN projects p ON p.id = g.project_id
			LEFT JOIN github_automation_policies gap ON gap.org_id = p.org_id AND gap.project_id = p.id
			ORDER BY ` + orderExpr + `
			LIMIT $` + fmt.Sprint(limitPos) + ` OFFSET $` + fmt.Sprint(offsetPos) + `
		),
		details AS MATERIALIZED (
			SELECT
				s.project_id, s.ecosystem, s.package_name, s.package_version, s.source_path,
				array_agg(DISTINCT s.vulnerability_id ORDER BY s.vulnerability_id) AS vulnerability_ids,
				COALESCE(jsonb_agg(to_jsonb(s.fixed_versions)) FILTER (WHERE s.severity_source <> 'informational' AND cardinality(s.fixed_versions) > 0), '[]'::jsonb) AS fixed_per_finding,
				max(` + exposureSQLExpr + `) AS exposure,
				bool_or(COALESCE(i.kev_exploited, false)) AS kev_exploited,
				max(i.epss_score) AS max_epss
			FROM scoped s
			JOIN paged p ON p.project_id=s.project_id AND p.ecosystem=s.ecosystem
				AND p.package_name=s.package_name AND p.package_version=s.package_version AND p.source_path=s.source_path
			LEFT JOIN scan_packages sp ON sp.scan_run_id = s.scan_run_id AND sp.purl = s.package_purl AND sp.source_path = s.source_path
			LEFT JOIN intelligence_matches m ON m.org_id=$1 AND m.scan_finding_id=s.finding_id
			LEFT JOIN intelligence_items i ON i.id=m.intelligence_item_id
			GROUP BY s.project_id, s.ecosystem, s.package_name, s.package_version, s.source_path
		)
		SELECT
			p.total_groups,
			(SELECT count(*)::int FROM scoped),
			p.project_id, p.repo_full_name, p.ecosystem, p.package_name, p.package_version, p.source_path,
			p.finding_count, p.critical, p.high, p.medium, p.low, p.unknown, p.fixable_count, p.max_rank,
			COALESCE(d.kev_exploited, false), d.max_epss,
			COALESCE(d.vulnerability_ids, '{}'::text[]),
			COALESCE(d.fixed_per_finding, '[]'::jsonb),
			COALESCE(d.exposure, 'unknown') AS exposure,
			(p.provider = 'github' AND NOT p.archived AND p.status = 'active') AS automation_available,
			(p.provider = 'github' AND NOT p.archived AND p.status = 'active')
				AND (p.disclosure = 'public' OR (p.private AND p.disclosure = 'auto')) AS can_track_issue,
			COALESCE((SELECT ai.external_url FROM github_automation_items ai
				WHERE ai.project_id=p.project_id AND ai.status='open' AND ai.kind='pull_request'
					AND ((ai.package_name=p.package_name AND ai.source_path=p.source_path)
						OR ai.vulnerability_ids && COALESCE(d.vulnerability_ids, '{}'::text[]))
				ORDER BY ai.updated_at DESC LIMIT 1), '') AS open_pr_url,
			COALESCE((SELECT ai.external_number FROM github_automation_items ai
				WHERE ai.project_id=p.project_id AND ai.status='open' AND ai.kind='pull_request'
					AND ((ai.package_name=p.package_name AND ai.source_path=p.source_path)
						OR ai.vulnerability_ids && COALESCE(d.vulnerability_ids, '{}'::text[]))
				ORDER BY ai.updated_at DESC LIMIT 1), 0) AS open_pr_number,
			COALESCE((SELECT ai.external_url FROM github_automation_items ai
				WHERE ai.project_id=p.project_id AND ai.status='open' AND ai.kind='issue'
					AND ((ai.package_name=p.package_name AND (ai.source_path='' OR ai.source_path=p.source_path))
						OR ai.vulnerability_ids && COALESCE(d.vulnerability_ids, '{}'::text[]))
				ORDER BY ai.updated_at DESC LIMIT 1), '') AS open_issue_url,
			COALESCE((SELECT ai.external_number FROM github_automation_items ai
				WHERE ai.project_id=p.project_id AND ai.status='open' AND ai.kind='issue'
					AND ((ai.package_name=p.package_name AND (ai.source_path='' OR ai.source_path=p.source_path))
						OR ai.vulnerability_ids && COALESCE(d.vulnerability_ids, '{}'::text[]))
				ORDER BY ai.updated_at DESC LIMIT 1), 0) AS open_issue_number
		FROM paged p
		LEFT JOIN details d ON d.project_id=p.project_id AND d.ecosystem=p.ecosystem
			AND d.package_name=p.package_name AND d.package_version=p.package_version AND d.source_path=p.source_path
		ORDER BY p.finding_count DESC, p.max_rank DESC, p.repo_full_name ASC,
			p.package_name ASC, p.package_version DESC, p.source_path ASC`

	out := []BoardPackageGroup{}
	totalGroups, totalFindings := 0, 0
	err := s.withReadWorkMem(ctx, func(tx pgx.Tx) error {
		rows, qerr := tx.Query(ctx, query, args...)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var (
				row             BoardPackageGroup
				maxRank         int
				vulnIDs         []string
				fixedPerFinding json.RawMessage
				automationReady bool
			)
			if err := rows.Scan(
				&totalGroups, &totalFindings,
				&row.ProjectID, &row.ProjectName, &row.Ecosystem, &row.PackageName, &row.PackageVersion, &row.SourcePath,
				&row.FindingCount, &row.Critical, &row.High, &row.Medium, &row.Low, &row.Unknown, &row.FixableCount, &maxRank,
				&row.KEVExploited, &row.MaxEPSS, &vulnIDs, &fixedPerFinding,
				&row.Exposure, &automationReady, &row.CanTrackIssue,
				&row.OpenPRURL, &row.OpenPRNumber, &row.OpenIssueURL, &row.OpenIssueNumber,
			); err != nil {
				return err
			}
			row.Key = fmt.Sprintf("%s|%s|%s|%s|%s", row.ProjectID.String(), row.Ecosystem, row.PackageName, row.PackageVersion, row.SourcePath)
			row.MaxSeverity = severityFromRank(maxRank)
			row.VulnerabilityIDs = nonNil(vulnIDs)
			var perFinding [][]string
			if len(fixedPerFinding) > 0 && json.Unmarshal(fixedPerFinding, &perFinding) == nil {
				row.SuggestedVersion = remediation.SelectSafeFixedVersionForGroup(row.PackageVersion, perFinding)
			}
			switch {
			case !automationReady:
				row.PRBlocker = "GitHub automation is unavailable for this repository"
			case row.SuggestedVersion == "":
				row.PRBlocker = "No security upgrade reported"
			case remediation.IsGoModuleSource(row.SourcePath) && row.PackageName == "stdlib":
				row.PRBlocker = "Upgrade the Go toolchain, including CI and build images"
			default:
				row.PRBlocker = remediation.PRBlocker(row.SourcePath)
			}
			row.CanTryPR = row.PRBlocker == ""
			row.CanPlanUpdate = automationReady && row.SuggestedVersion != "" &&
				row.PRBlocker != "" && (!remediation.IsGoModuleSource(row.SourcePath) || row.PackageName != "stdlib")
			out = append(out, row)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, 0, err
	}
	return out, totalGroups, totalFindings, nil
}
