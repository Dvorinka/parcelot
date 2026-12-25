package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// DependencyIndexEntry is the cross-project blast-radius view of one exact
// package version enriched with latest-scan vulnerability counts.
type DependencyIndexEntry struct {
	Package         DependencyPackage `json:"package"`
	ProjectCount    int               `json:"project_count"`
	Occurrences     int               `json:"occurrences"`
	DirectCount     int               `json:"direct_count"`
	TransitiveCount int               `json:"transitive_count"`
	UnknownCount    int               `json:"unknown_count"`
	ProjectNames    []string          `json:"project_names"`
	ProjectIDs      []uuid.UUID       `json:"project_ids"`
	VulnCount       int               `json:"vuln_count"`
	MaxSeverity     string            `json:"max_severity"`
	KEVExploited    bool              `json:"kev_exploited"`
	LastUpdatedAt   time.Time         `json:"last_updated_at"`
}

// DependencyPackageGroup is one package identity (ecosystem, namespace, name)
// with every exact version entry grouped together for the Dependencies page.
type DependencyPackageGroup struct {
	Ecosystem       string                 `json:"ecosystem"`
	Namespace       string                 `json:"namespace"`
	Name            string                 `json:"name"`
	VersionCount    int                    `json:"version_count"`
	ProjectCount    int                    `json:"project_count"`
	Occurrences     int                    `json:"occurrences"`
	DirectCount     int                    `json:"direct_count"`
	TransitiveCount int                    `json:"transitive_count"`
	UnknownCount    int                    `json:"unknown_count"`
	VulnCount       int                    `json:"vuln_count"`
	MaxSeverity     string                 `json:"max_severity"`
	KEVExploited    bool                   `json:"kev_exploited"`
	Sprawled        bool                   `json:"sprawled"`
	LastUpdatedAt   time.Time              `json:"last_updated_at"`
	Versions        []DependencyIndexEntry `json:"versions"`
}

// DependencyEcosystemCount summarizes package inventory and vulnerable counts for one ecosystem.
type DependencyEcosystemCount struct {
	Ecosystem  string `json:"ecosystem"`
	Packages   int    `json:"packages"`
	Vulnerable int    `json:"vulnerable"`
}

// DependencyIndexSummary summarizes portfolio dependency index totals and ecosystems.
type DependencyIndexSummary struct {
	TotalPackages      int                        `json:"total_packages"`
	VulnerablePackages int                        `json:"vulnerable_packages"`
	Ecosystems         []DependencyEcosystemCount `json:"ecosystems"`
}

// DependencyPackageEcosystemCount summarizes package identities, versions and vulnerable/sprawled packages per ecosystem.
type DependencyPackageEcosystemCount struct {
	Ecosystem  string `json:"ecosystem"`
	Packages   int    `json:"packages"`
	Versions   int    `json:"versions"`
	Vulnerable int    `json:"vulnerable"`
	Sprawled   int    `json:"sprawled"`
}

// DependencyPackageIndexSummary summarizes the grouped package index.
type DependencyPackageIndexSummary struct {
	TotalPackages      int                               `json:"total_packages"`
	TotalVersions      int                               `json:"total_versions"`
	VulnerablePackages int                               `json:"vulnerable_packages"`
	SprawledPackages   int                               `json:"sprawled_packages"`
	Ecosystems         []DependencyPackageEcosystemCount `json:"ecosystems"`
}

// DependencyIndexFilter configures filtering and ordering of the dependency index.
type DependencyIndexFilter struct {
	Ecosystem      string
	ProjectID      *uuid.UUID
	Relationship   string
	Query          string
	VulnerableOnly bool
	KEVOnly        bool
	SprawlOnly     bool
	Sort           string
	Limit          int
	Offset         int
}

type dependencyIndexQueryBase struct {
	baseCTE       string
	baseArgs      []any
	filteredConds []string
	filteredArgs  []any
}

func validDependencyIndexEcosystem(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "npm", "golang", "pypi", "cargo", "maven", "gem", "composer",
		"nuget", "pub", "docker", "githubactions", "terraform":
		return true
	default:
		return false
	}
}

// buildDependencyIndexQuery assembles the shared inventory/vulnerability CTE
// and the filtered WHERE conditions used by both the version and package views.
func (s *Store) buildDependencyIndexQuery(ctx context.Context, orgID uuid.UUID, filter DependencyIndexFilter) (dependencyIndexQueryBase, error) {
	ecosystem := strings.ToLower(strings.TrimSpace(filter.Ecosystem))
	if !validDependencyIndexEcosystem(ecosystem) {
		return dependencyIndexQueryBase{}, fmt.Errorf("unsupported ecosystem %q", filter.Ecosystem)
	}
	relationship := strings.ToLower(strings.TrimSpace(filter.Relationship))
	switch relationship {
	case "", "direct", "transitive", "unknown":
	default:
		return dependencyIndexQueryBase{}, fmt.Errorf("unsupported relationship %q", filter.Relationship)
	}

	args := []any{orgID}
	occWhere := ""
	occWhere, args = appendProjectVisibilityFilter(ctx, "$1", "o.project_id", occWhere, args)
	scanWhere := ""
	scanWhere, args = appendProjectVisibilityFilter(ctx, "$1", "sl.project_id", "", args)
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		occWhere += fmt.Sprintf(" AND (lower(p.name) LIKE $%d OR lower(p.namespace) LIKE $%d OR lower(p.purl) LIKE $%d)", pos, pos, pos)
		scanWhere += fmt.Sprintf(" AND (lower(sp.name) LIKE $%d OR lower(sp.purl) LIKE $%d)", pos, pos)
	}

	vulnVisWhere := ""
	vulnVisWhere, args = appendProjectVisibilityFilter(ctx, "$1", "lv.project_id", vulnVisWhere, args)

	projScopeCond := "1=1"
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		projScopeCond = fmt.Sprintf("$%d = ANY(a.project_ids)", len(args))
	}

	baseCTE := `
		WITH latest_snap AS (
			SELECT DISTINCT ON (project_id) id, project_id
			FROM repository_snapshots WHERE org_id=$1
			ORDER BY project_id, created_at DESC
		), latest_vuln AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), kev_by_finding AS (
			SELECT m.scan_finding_id, bool_or(i.kev_exploited) AS kev_exploited
			FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id=m.scan_finding_id AND sf.org_id=$1
			JOIN latest_vuln lv ON lv.scan_run_id=sf.scan_run_id
			JOIN intelligence_items i ON i.id=m.intelligence_item_id
			WHERE m.org_id=$1
			GROUP BY m.scan_finding_id
		), vuln_by_purl AS (
			SELECT f.package_purl,
				COUNT(DISTINCT f.vulnerability_id)::int AS vuln_count,
				max(CASE upper(f.severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_sev_rank,
				bool_or(COALESCE(kf.kev_exploited, false)) AS kev_exploited
			FROM scan_findings f
			JOIN latest_vuln lv ON lv.scan_run_id = f.scan_run_id
			LEFT JOIN kev_by_finding kf ON kf.scan_finding_id = f.id
			WHERE f.org_id=$1` + vulnVisWhere + `
			GROUP BY f.package_purl
		), scan_latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			JOIN projects pr ON pr.id=e.project_id AND pr.org_id=e.org_id AND pr.status='active'
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			  AND NOT EXISTS (SELECT 1 FROM latest_snap ls WHERE ls.project_id=e.project_id)
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), scan_pkg_agg AS (
			SELECT (array_agg(sp.id ORDER BY sp.id))[1] AS id, sp.org_id, ` + normalizedEcosystemSQLExpr("sp.ecosystem") + ` AS ecosystem,
				''::text AS namespace, sp.name, sp.version, sp.purl,
				min(se.created_at) AS created_at, max(se.finished_at) AS updated_at,
				count(DISTINCT sl.project_id)::int AS project_count,
				count(*)::int AS occurrences,
				0::int AS direct_count, 0::int AS transitive_count,
				array_agg(DISTINCT sl.project_id) AS project_ids,
				jsonb_agg(DISTINCT jsonb_build_object('id', pr.id, 'name', pr.repo_full_name)) AS projects_json,
				max(se.finished_at) AS last_updated_at
			FROM scan_latest sl
			JOIN scan_evidence se ON se.scan_run_id=sl.scan_run_id AND se.org_id=$1
			JOIN scan_packages sp ON sp.scan_run_id=se.scan_run_id AND sp.org_id=$1
			JOIN projects pr ON pr.id=sl.project_id AND pr.org_id=$1
			WHERE 1=1` + scanWhere + `
			GROUP BY sp.org_id, ` + normalizedEcosystemSQLExpr("sp.ecosystem") + `, sp.name, sp.version, sp.purl
		), pkg_agg AS (
			SELECT p.id, p.org_id, ` + normalizedEcosystemSQLExpr("p.ecosystem") + ` AS ecosystem,
				p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at,
				count(DISTINCT o.project_id)::int AS project_count,
				count(*)::int AS occurrences,
				count(*) FILTER (WHERE o.relationship='direct')::int AS direct_count,
				count(*) FILTER (WHERE o.relationship='transitive')::int AS transitive_count,
				array_agg(DISTINCT o.project_id) AS project_ids,
				jsonb_agg(DISTINCT jsonb_build_object('id', pr.id, 'name', pr.repo_full_name)) AS projects_json,
				max(o.updated_at) AS last_updated_at
			FROM dependency_occurrences o
			JOIN latest_snap latest ON latest.id=o.snapshot_id AND latest.project_id=o.project_id
			JOIN dependency_packages p ON p.id=o.dependency_package_id
			JOIN projects pr ON pr.id=o.project_id AND pr.org_id=o.org_id
			WHERE o.org_id=$1 AND pr.status='active'` + occWhere + `
			GROUP BY p.id, p.org_id, ` + normalizedEcosystemSQLExpr("p.ecosystem") + `, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at
			UNION ALL
			SELECT id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at,
				project_count, occurrences, direct_count, transitive_count, project_ids, projects_json, last_updated_at
			FROM scan_pkg_agg
		), enriched AS (
			SELECT a.*,
				COALESCE(v.vuln_count, 0)::int AS vuln_count,
				COALESCE(v.max_sev_rank, 0)::int AS max_sev_rank,
				COALESCE(v.kev_exploited, false) AS kev_exploited
			FROM pkg_agg a
			LEFT JOIN vuln_by_purl v ON v.package_purl = a.purl
			WHERE ` + projScopeCond + `
		)`

	filteredArgs := append([]any(nil), args...)
	filteredConds := []string{"1=1"}
	if ecosystem != "" {
		filteredArgs = append(filteredArgs, ecosystem)
		filteredConds = append(filteredConds, fmt.Sprintf("ecosystem=$%d", len(filteredArgs)))
	}
	if filter.VulnerableOnly {
		filteredConds = append(filteredConds, "vuln_count > 0")
	}
	if filter.KEVOnly {
		filteredConds = append(filteredConds, "kev_exploited")
	}
	switch relationship {
	case "direct":
		filteredConds = append(filteredConds, "direct_count > 0")
	case "transitive":
		filteredConds = append(filteredConds, "transitive_count > 0")
	case "unknown":
		filteredConds = append(filteredConds, "(occurrences - direct_count - transitive_count) > 0")
	}

	return dependencyIndexQueryBase{
		baseCTE:       baseCTE,
		baseArgs:      args,
		filteredConds: filteredConds,
		filteredArgs:  filteredArgs,
	}, nil
}

// buildDependencyPackagesBase builds the shared dependency inventory/latest
// vulnerability CTE without per-request filters so grouped packages can compute
// page rows and totals from one materialized execution.
func (s *Store) buildDependencyPackagesBase(ctx context.Context, orgID uuid.UUID) (string, []any) {
	args := []any{orgID}
	occWhere := ""
	occWhere, args = appendProjectVisibilityFilter(ctx, "$1", "o.project_id", occWhere, args)
	scanWhere := ""
	scanWhere, args = appendProjectVisibilityFilter(ctx, "$1", "sl.project_id", scanWhere, args)
	vulnVisWhere := ""
	vulnVisWhere, args = appendProjectVisibilityFilter(ctx, "$1", "lv.project_id", vulnVisWhere, args)
	baseCTE := `
		WITH latest_snap AS (
			SELECT DISTINCT ON (project_id) id, project_id
			FROM repository_snapshots WHERE org_id=$1
			ORDER BY project_id, created_at DESC
		), latest_vuln AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), kev_by_finding AS (
			SELECT m.scan_finding_id, bool_or(i.kev_exploited) AS kev_exploited
			FROM intelligence_matches m
			JOIN scan_findings sf ON sf.id=m.scan_finding_id AND sf.org_id=$1
			JOIN latest_vuln lv ON lv.scan_run_id=sf.scan_run_id
			JOIN intelligence_items i ON i.id=m.intelligence_item_id
			WHERE m.org_id=$1
			GROUP BY m.scan_finding_id
		), vuln_by_purl AS (
			SELECT f.package_purl,
				COUNT(DISTINCT f.vulnerability_id)::int AS vuln_count,
				max(CASE upper(f.severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END)::int AS max_sev_rank,
				bool_or(COALESCE(kf.kev_exploited, false)) AS kev_exploited
			FROM scan_findings f
			JOIN latest_vuln lv ON lv.scan_run_id = f.scan_run_id
			LEFT JOIN kev_by_finding kf ON kf.scan_finding_id = f.id
			WHERE f.org_id=$1` + vulnVisWhere + `
			GROUP BY f.package_purl
		), scan_latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			JOIN projects pr ON pr.id=e.project_id AND pr.org_id=e.org_id AND pr.status='active'
			WHERE e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch
			  AND NOT EXISTS (SELECT 1 FROM latest_snap ls WHERE ls.project_id=e.project_id)
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		), scan_pkg_agg AS (
			SELECT (array_agg(sp.id ORDER BY sp.id))[1] AS id, sp.org_id, ` + normalizedEcosystemSQLExpr("sp.ecosystem") + ` AS ecosystem,
				''::text AS namespace, sp.name, sp.version, sp.purl,
				min(se.created_at) AS created_at, max(se.finished_at) AS updated_at,
				count(DISTINCT sl.project_id)::int AS project_count,
				count(*)::int AS occurrences,
				0::int AS direct_count, 0::int AS transitive_count,
				array_agg(DISTINCT sl.project_id) AS project_ids,
				jsonb_agg(DISTINCT jsonb_build_object('id', pr.id, 'name', pr.repo_full_name)) AS projects_json,
				max(se.finished_at) AS last_updated_at
			FROM scan_latest sl
			JOIN scan_evidence se ON se.scan_run_id=sl.scan_run_id AND se.org_id=$1
			JOIN scan_packages sp ON sp.scan_run_id=se.scan_run_id AND sp.org_id=$1
			JOIN projects pr ON pr.id=sl.project_id AND pr.org_id=$1
			WHERE 1=1` + scanWhere + `
			GROUP BY sp.org_id, ` + normalizedEcosystemSQLExpr("sp.ecosystem") + `, sp.name, sp.version, sp.purl
		), pkg_agg AS (
			SELECT p.id, p.org_id, ` + normalizedEcosystemSQLExpr("p.ecosystem") + ` AS ecosystem,
				p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at,
				count(DISTINCT o.project_id)::int AS project_count,
				count(*)::int AS occurrences,
				count(*) FILTER (WHERE o.relationship='direct')::int AS direct_count,
				count(*) FILTER (WHERE o.relationship='transitive')::int AS transitive_count,
				array_agg(DISTINCT o.project_id) AS project_ids,
				jsonb_agg(DISTINCT jsonb_build_object('id', pr.id, 'name', pr.repo_full_name)) AS projects_json,
				max(o.updated_at) AS last_updated_at
			FROM dependency_occurrences o
			JOIN latest_snap latest ON latest.id=o.snapshot_id AND latest.project_id=o.project_id
			JOIN dependency_packages p ON p.id=o.dependency_package_id
			JOIN projects pr ON pr.id=o.project_id AND pr.org_id=o.org_id
			WHERE o.org_id=$1 AND pr.status='active'` + occWhere + `
			GROUP BY p.id, p.org_id, ` + normalizedEcosystemSQLExpr("p.ecosystem") + `, p.namespace, p.name, p.version, p.purl, p.created_at, p.updated_at
			UNION ALL
			SELECT id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at,
				project_count, occurrences, direct_count, transitive_count, project_ids, projects_json, last_updated_at
			FROM scan_pkg_agg
		), enriched AS (
			SELECT a.*,
				COALESCE(v.vuln_count, 0)::int AS vuln_count,
				COALESCE(v.max_sev_rank, 0)::int AS max_sev_rank,
				COALESCE(v.kev_exploited, false) AS kev_exploited
			FROM pkg_agg a
			LEFT JOIN vuln_by_purl v ON v.package_purl = a.purl
		)`
	return baseCTE, args
}

func dependencyIndexVersionOrderSQL(sort string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "", "projects":
		return "project_count DESC, occurrences DESC, vuln_count DESC, ecosystem, namespace, name, version", nil
	case "vulns":
		return "kev_exploited DESC, max_sev_rank DESC, vuln_count DESC, project_count DESC, name, version", nil
	case "occurrences":
		return "occurrences DESC, project_count DESC, vuln_count DESC, name, version", nil
	case "name":
		return "name ASC, version ASC, ecosystem ASC", nil
	default:
		return "", fmt.Errorf("unsupported sort %q", sort)
	}
}

func dependencyPackageOrderSQL(sort string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "", "projects":
		return "COALESCE(SUM(project_count), 0) DESC, COALESCE(SUM(occurrences), 0) DESC, COALESCE(SUM(vuln_count), 0) DESC, ecosystem, namespace, name", nil
	case "vulns":
		return "COALESCE(BOOL_OR(kev_exploited), false) DESC, COALESCE(MAX(max_sev_rank), 0) DESC, COALESCE(SUM(vuln_count), 0) DESC, COALESCE(SUM(project_count), 0) DESC, name, ecosystem, namespace", nil
	case "occurrences":
		return "COALESCE(SUM(occurrences), 0) DESC, COALESCE(SUM(project_count), 0) DESC, COALESCE(SUM(vuln_count), 0) DESC, name, ecosystem, namespace", nil
	case "name":
		return "name ASC, ecosystem ASC, namespace ASC", nil
	default:
		return "", fmt.Errorf("unsupported sort %q", sort)
	}
}

func dependencyPackageGroupedOrderSQL(sort string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "", "projects":
		return "project_count DESC, occurrences DESC, vuln_count DESC, ecosystem, namespace, name", nil
	case "vulns":
		return "kev_exploited DESC, max_sev_rank DESC, vuln_count DESC, project_count DESC, name, ecosystem, namespace", nil
	case "occurrences":
		return "occurrences DESC, project_count DESC, vuln_count DESC, name, ecosystem, namespace", nil
	case "name":
		return "name ASC, ecosystem ASC, namespace ASC", nil
	default:
		return "", fmt.Errorf("unsupported sort %q", sort)
	}
}

// DependencyIndex lists package versions across the latest inventory snapshot
// of every project in the organization.
func (s *Store) DependencyIndex(ctx context.Context, orgID uuid.UUID, ecosystem, query string, limit, offset int) ([]DependencyIndexEntry, int, error) {
	entries, _, total, err := s.DependencyIndexFiltered(ctx, orgID, DependencyIndexFilter{
		Ecosystem: ecosystem,
		Query:     query,
		Limit:     limit,
		Offset:    offset,
	})
	return entries, total, err
}

// DependencyIndexFiltered lists package versions across latest inventory snapshots with
// ecosystem facets, optional vulnerable-only filter, sort ordering, and vulnerability counts.
func (s *Store) DependencyIndexFiltered(ctx context.Context, orgID uuid.UUID, filter DependencyIndexFilter) ([]DependencyIndexEntry, DependencyIndexSummary, int, error) {
	base, err := s.buildDependencyIndexQuery(ctx, orgID, filter)
	if err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	orderSQL, err := dependencyIndexVersionOrderSQL(filter.Sort)
	if err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}

	var (
		summary = DependencyIndexSummary{Ecosystems: []DependencyEcosystemCount{}}
		out     = []DependencyIndexEntry{}
		total   int
		ecoErr  error
		pageErr error
		wg      sync.WaitGroup
	)
	wg.Add(2)

	go func() {
		defer wg.Done()
		ecoRows, err := s.pool.Query(ctx, base.baseCTE+`
			SELECT ecosystem, COUNT(*)::int AS packages, COUNT(*) FILTER (WHERE vuln_count > 0)::int AS vulnerable
			FROM enriched
			GROUP BY ecosystem
			ORDER BY packages DESC, ecosystem ASC`, base.baseArgs...)
		if err != nil {
			ecoErr = err
			return
		}
		defer ecoRows.Close()
		for ecoRows.Next() {
			var ec DependencyEcosystemCount
			if err := ecoRows.Scan(&ec.Ecosystem, &ec.Packages, &ec.Vulnerable); err != nil {
				ecoErr = err
				return
			}
			summary.TotalPackages += ec.Packages
			summary.VulnerablePackages += ec.Vulnerable
			summary.Ecosystems = append(summary.Ecosystems, ec)
		}
		if err := ecoRows.Err(); err != nil {
			ecoErr = err
		}
	}()

	go func() {
		defer wg.Done()
		queryArgs := append(append([]any(nil), base.filteredArgs...), limit, offset)
		limitPos := len(queryArgs) - 1
		offsetPos := len(queryArgs)
		rows, err := s.pool.Query(ctx, base.baseCTE+`
			SELECT id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at,
				project_count, occurrences, direct_count, transitive_count, projects_json, vuln_count, max_sev_rank, kev_exploited, last_updated_at,
				COUNT(*) OVER()::int AS total_count
			FROM enriched
			WHERE `+strings.Join(base.filteredConds, " AND ")+`
			ORDER BY `+orderSQL+`
			LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
		if err != nil {
			pageErr = err
			return
		}
		defer rows.Close()
		list := []DependencyIndexEntry{}
		for rows.Next() {
			var entry DependencyIndexEntry
			var projectsRaw json.RawMessage
			var sevRank int
			if err := rows.Scan(&entry.Package.ID, &entry.Package.OrgID, &entry.Package.Ecosystem,
				&entry.Package.Namespace, &entry.Package.Name, &entry.Package.Version, &entry.Package.PURL,
				&entry.Package.CreatedAt, &entry.Package.UpdatedAt, &entry.ProjectCount, &entry.Occurrences,
				&entry.DirectCount, &entry.TransitiveCount, &projectsRaw, &entry.VulnCount, &sevRank, &entry.KEVExploited, &entry.LastUpdatedAt, &total); err != nil {
				pageErr = err
				return
			}
			if entry.VulnCount > 0 {
				entry.MaxSeverity = severityFromRank(sevRank)
			}
			if unk := entry.Occurrences - entry.DirectCount - entry.TransitiveCount; unk > 0 {
				entry.UnknownCount = unk
			}
			entry.ProjectIDs, entry.ProjectNames = decodeProjectRefs(projectsRaw)
			list = append(list, entry)
		}
		if err := rows.Err(); err != nil {
			pageErr = err
			return
		}
		if len(list) == 0 && offset > 0 {
			_ = s.pool.QueryRow(ctx, base.baseCTE+` SELECT count(*)::int FROM enriched WHERE `+strings.Join(base.filteredConds, " AND "), base.filteredArgs...).Scan(&total)
		}
		out = list
	}()

	wg.Wait()
	if ecoErr != nil {
		return nil, DependencyIndexSummary{}, 0, ecoErr
	}
	if pageErr != nil {
		return nil, DependencyIndexSummary{}, 0, pageErr
	}
	return out, summary, total, nil
}

// DependencyPackagesFiltered lists package identities across the latest
// inventory snapshots with every exact version grouped into one row. Summary
// and page rows are computed from one materialized CTE execution.
func (s *Store) DependencyPackagesFiltered(ctx context.Context, orgID uuid.UUID, filter DependencyIndexFilter) ([]DependencyPackageGroup, DependencyPackageIndexSummary, int, error) {
	baseCTE, baseArgs := s.buildDependencyPackagesBase(ctx, orgID)
	ecosystem := strings.ToLower(strings.TrimSpace(filter.Ecosystem))
	if !validDependencyIndexEcosystem(ecosystem) {
		return nil, DependencyPackageIndexSummary{}, 0, fmt.Errorf("unsupported ecosystem %q", filter.Ecosystem)
	}
	relationship := strings.ToLower(strings.TrimSpace(filter.Relationship))
	switch relationship {
	case "", "direct", "transitive", "unknown":
	default:
		return nil, DependencyPackageIndexSummary{}, 0, fmt.Errorf("unsupported relationship %q", filter.Relationship)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	groupOrderSQL, err := dependencyPackageGroupedOrderSQL(filter.Sort)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	args := append([]any(nil), baseArgs...)
	pageConds := []string{"1=1"}
	if ecosystem != "" {
		args = append(args, ecosystem)
		pageConds = append(pageConds, fmt.Sprintf("ecosystem=$%d", len(args)))
	}
	if filter.VulnerableOnly {
		pageConds = append(pageConds, "vuln_count > 0")
	}
	if filter.KEVOnly {
		pageConds = append(pageConds, "kev_exploited")
	}
	switch relationship {
	case "direct":
		pageConds = append(pageConds, "direct_count > 0")
	case "transitive":
		pageConds = append(pageConds, "transitive_count > 0")
	case "unknown":
		pageConds = append(pageConds, "(occurrences - direct_count - transitive_count) > 0")
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		pos := len(args)
		pageConds = append(pageConds, fmt.Sprintf("(lower(name) LIKE $%d OR lower(namespace) LIKE $%d OR lower(purl) LIKE $%d)", pos, pos, pos))
	}
	if filter.ProjectID != nil {
		args = append(args, *filter.ProjectID)
		pageConds = append(pageConds, fmt.Sprintf("$%d = ANY(project_ids)", len(args)))
	}
	havingSQL := ""
	if filter.SprawlOnly {
		havingSQL = " HAVING COUNT(*) > 1"
	}
	queryArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	orderSQL := groupOrderSQL
	query := baseCTE + fmt.Sprintf(`, summary_grouped AS (
			SELECT ecosystem, namespace, name,
				COUNT(*)::int AS versions,
				COUNT(*) FILTER (WHERE vuln_count > 0)::int AS vuln_versions
			FROM enriched
			GROUP BY ecosystem, namespace, name
		), summary_doc AS (
			SELECT jsonb_build_object(
				'total_packages', COALESCE(SUM(packages), 0)::int,
				'total_versions', COALESCE(SUM(versions), 0)::int,
				'vulnerable_packages', COALESCE(SUM(vulnerable), 0)::int,
				'sprawled_packages', COALESCE(SUM(sprawled), 0)::int,
				'ecosystems', COALESCE(jsonb_agg(jsonb_build_object(
					'ecosystem', ecosystem,
					'packages', packages,
					'versions', versions,
					'vulnerable', vulnerable,
					'sprawled', sprawled
				) ORDER BY versions DESC, ecosystem ASC), '[]'::jsonb)
			) AS doc
			FROM (
				SELECT ecosystem,
					COUNT(*)::int AS packages,
					COALESCE(SUM(versions), 0)::int AS versions,
					COUNT(*) FILTER (WHERE vuln_versions > 0)::int AS vulnerable,
					COUNT(*) FILTER (WHERE versions > 1)::int AS sprawled
				FROM summary_grouped
				GROUP BY ecosystem
			) e
		), filtered AS (
			SELECT * FROM enriched WHERE %s
		), filtered_groups AS (
			SELECT ecosystem, namespace, name,
				COUNT(*)::int AS version_count,
				COALESCE(SUM(project_count), 0)::int AS project_count,
				COALESCE(SUM(occurrences), 0)::int AS occurrences,
				COALESCE(SUM(direct_count), 0)::int AS direct_count,
				COALESCE(SUM(transitive_count), 0)::int AS transitive_count,
				COALESCE(SUM(vuln_count), 0)::int AS vuln_count,
				COALESCE(MAX(max_sev_rank), 0)::int AS max_sev_rank,
				COALESCE(BOOL_OR(kev_exploited), false) AS kev_exploited,
				MAX(last_updated_at) AS last_updated_at
			FROM filtered
			GROUP BY ecosystem, namespace, name%s
		), paged_keys AS (
			SELECT *, ROW_NUMBER() OVER (ORDER BY %s) AS ord
			FROM filtered_groups
			ORDER BY %s
			LIMIT $%d OFFSET $%d
		), paged_versions AS (
			SELECT k.*, COALESCE(jsonb_agg(jsonb_build_object(
				'id', f.id,
				'org_id', f.org_id,
				'ecosystem', f.ecosystem,
				'namespace', f.namespace,
				'name', f.name,
				'version', f.version,
				'purl', f.purl,
				'created_at', f.created_at,
				'updated_at', f.updated_at,
				'project_count', f.project_count,
				'occurrences', f.occurrences,
				'direct_count', f.direct_count,
				'transitive_count', f.transitive_count,
				'projects_json', f.projects_json,
				'vuln_count', f.vuln_count,
				'max_sev_rank', f.max_sev_rank,
				'kev_exploited', f.kev_exploited,
				'last_updated_at', f.last_updated_at
			) ORDER BY f.project_count DESC, f.occurrences DESC, f.version ASC), '[]'::jsonb) AS versions_json
			FROM paged_keys k
			JOIN filtered f ON f.ecosystem=k.ecosystem AND f.namespace=k.namespace AND f.name=k.name
			GROUP BY k.ecosystem, k.namespace, k.name, k.version_count, k.project_count, k.occurrences,
				k.direct_count, k.transitive_count, k.vuln_count, k.max_sev_rank, k.kev_exploited, k.last_updated_at, k.ord
		)
		SELECT 0 AS ord, 'summary' AS kind,
			jsonb_build_object(
				'summary', (SELECT doc FROM summary_doc),
				'total', (SELECT COUNT(*)::int FROM filtered_groups)
			) AS payload
		UNION ALL
		SELECT k.ord, 'group' AS kind, to_jsonb(k) AS payload FROM paged_versions k
		ORDER BY ord`, strings.Join(pageConds, " AND "), havingSQL, orderSQL, orderSQL, limitPos, offsetPos)

	summary := DependencyPackageIndexSummary{Ecosystems: []DependencyPackageEcosystemCount{}}
	groups := []DependencyPackageGroup{}
	total := 0
	type rawVersion struct {
		ID              uuid.UUID       `json:"id"`
		OrgID           uuid.UUID       `json:"org_id"`
		Ecosystem       string          `json:"ecosystem"`
		Namespace       string          `json:"namespace"`
		Name            string          `json:"name"`
		Version         string          `json:"version"`
		PURL            string          `json:"purl"`
		CreatedAt       time.Time       `json:"created_at"`
		UpdatedAt       time.Time       `json:"updated_at"`
		ProjectCount    int             `json:"project_count"`
		Occurrences     int             `json:"occurrences"`
		DirectCount     int             `json:"direct_count"`
		TransitiveCount int             `json:"transitive_count"`
		ProjectsJSON    json.RawMessage `json:"projects_json"`
		VulnCount       int             `json:"vuln_count"`
		MaxSevRank      int             `json:"max_sev_rank"`
		KEVExploited    bool            `json:"kev_exploited"`
		LastUpdatedAt   time.Time       `json:"last_updated_at"`
	}
	type rawGroup struct {
		Ecosystem       string       `json:"ecosystem"`
		Namespace       string       `json:"namespace"`
		Name            string       `json:"name"`
		VersionCount    int          `json:"version_count"`
		ProjectCount    int          `json:"project_count"`
		Occurrences     int          `json:"occurrences"`
		DirectCount     int          `json:"direct_count"`
		TransitiveCount int          `json:"transitive_count"`
		VulnCount       int          `json:"vuln_count"`
		MaxSevRank      int          `json:"max_sev_rank"`
		KEVExploited    bool         `json:"kev_exploited"`
		LastUpdatedAt   time.Time    `json:"last_updated_at"`
		Versions        []rawVersion `json:"versions_json"`
	}
	rows, err := s.pool.Query(ctx, query, queryArgs...)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			ord  int
			kind string
			raw  []byte
		)
		if err := rows.Scan(&ord, &kind, &raw); err != nil {
			return nil, DependencyPackageIndexSummary{}, 0, err
		}
		switch kind {
		case "summary":
			var doc struct {
				Summary DependencyPackageIndexSummary `json:"summary"`
				Total   int                           `json:"total"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				return nil, DependencyPackageIndexSummary{}, 0, fmt.Errorf("decode dependency package summary: %w", err)
			}
			summary = doc.Summary
			if summary.Ecosystems == nil {
				summary.Ecosystems = []DependencyPackageEcosystemCount{}
			}
			total = doc.Total
		case "group":
			var rv rawGroup
			if err := json.Unmarshal(raw, &rv); err != nil {
				return nil, DependencyPackageIndexSummary{}, 0, fmt.Errorf("decode dependency package group: %w", err)
			}
			group := DependencyPackageGroup{
				Ecosystem:       rv.Ecosystem,
				Namespace:       rv.Namespace,
				Name:            rv.Name,
				VersionCount:    rv.VersionCount,
				ProjectCount:    rv.ProjectCount,
				Occurrences:     rv.Occurrences,
				DirectCount:     rv.DirectCount,
				TransitiveCount: rv.TransitiveCount,
				VulnCount:       rv.VulnCount,
				KEVExploited:    rv.KEVExploited,
				LastUpdatedAt:   rv.LastUpdatedAt,
				Sprawled:        rv.VersionCount > 1,
			}
			if rv.MaxSevRank > 0 {
				group.MaxSeverity = severityFromRank(rv.MaxSevRank)
			}
			if unk := group.Occurrences - group.DirectCount - group.TransitiveCount; unk > 0 {
				group.UnknownCount = unk
			}
			group.Versions = make([]DependencyIndexEntry, 0, len(rv.Versions))
			projects := map[uuid.UUID]struct{}{}
			for _, r := range rv.Versions {
				entry := DependencyIndexEntry{
					Package: DependencyPackage{
						ID:        r.ID,
						OrgID:     r.OrgID,
						Ecosystem: r.Ecosystem,
						Namespace: r.Namespace,
						Name:      r.Name,
						Version:   r.Version,
						PURL:      r.PURL,
						CreatedAt: r.CreatedAt,
						UpdatedAt: r.UpdatedAt,
					},
					ProjectCount:    r.ProjectCount,
					Occurrences:     r.Occurrences,
					DirectCount:     r.DirectCount,
					TransitiveCount: r.TransitiveCount,
					VulnCount:       r.VulnCount,
					KEVExploited:    r.KEVExploited,
					LastUpdatedAt:   r.LastUpdatedAt,
				}
				if entry.VulnCount > 0 {
					entry.MaxSeverity = severityFromRank(r.MaxSevRank)
				}
				if unk := entry.Occurrences - entry.DirectCount - entry.TransitiveCount; unk > 0 {
					entry.UnknownCount = unk
				}
				entry.ProjectIDs, entry.ProjectNames = decodeProjectRefs(r.ProjectsJSON)
				for _, pid := range entry.ProjectIDs {
					projects[pid] = struct{}{}
				}
				group.Versions = append(group.Versions, entry)
			}
			if len(projects) > 0 {
				group.ProjectCount = len(projects)
			}
			groups = append(groups, group)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	return groups, summary, total, nil
}
