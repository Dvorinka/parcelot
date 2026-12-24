package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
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
			SELECT (array_agg(sp.id))[1] AS id, sp.org_id, ` + normalizedEcosystemSQLExpr("sp.ecosystem") + ` AS ecosystem,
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

	summary := DependencyIndexSummary{Ecosystems: []DependencyEcosystemCount{}}
	ecoRows, err := s.pool.Query(ctx, base.baseCTE+`
		SELECT ecosystem, COUNT(*)::int AS packages, COUNT(*) FILTER (WHERE vuln_count > 0)::int AS vulnerable
		FROM enriched
		GROUP BY ecosystem
		ORDER BY packages DESC, ecosystem ASC`, base.baseArgs...)
	if err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}
	for ecoRows.Next() {
		var ec DependencyEcosystemCount
		if err := ecoRows.Scan(&ec.Ecosystem, &ec.Packages, &ec.Vulnerable); err != nil {
			ecoRows.Close()
			return nil, DependencyIndexSummary{}, 0, err
		}
		summary.TotalPackages += ec.Packages
		summary.VulnerablePackages += ec.Vulnerable
		summary.Ecosystems = append(summary.Ecosystems, ec)
	}
	if err := ecoRows.Err(); err != nil {
		ecoRows.Close()
		return nil, DependencyIndexSummary{}, 0, err
	}
	ecoRows.Close()

	queryArgs := append([]any(nil), base.filteredArgs...)
	filteredConds := base.filteredConds
	var total int
	if err := s.pool.QueryRow(ctx, base.baseCTE+` SELECT count(*)::int FROM enriched WHERE `+strings.Join(filteredConds, " AND "), queryArgs...).Scan(&total); err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}

	queryArgs = append(queryArgs, limit, offset)
	limitPos := len(queryArgs) - 1
	offsetPos := len(queryArgs)
	rows, err := s.pool.Query(ctx, base.baseCTE+`
		SELECT id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at,
			project_count, occurrences, direct_count, transitive_count, projects_json, vuln_count, max_sev_rank, kev_exploited, last_updated_at
		FROM enriched
		WHERE `+strings.Join(filteredConds, " AND ")+`
		ORDER BY `+orderSQL+`
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), queryArgs...)
	if err != nil {
		return nil, DependencyIndexSummary{}, 0, err
	}
	defer rows.Close()

	out := []DependencyIndexEntry{}
	for rows.Next() {
		var entry DependencyIndexEntry
		var projectsRaw json.RawMessage
		var sevRank int
		if err := rows.Scan(&entry.Package.ID, &entry.Package.OrgID, &entry.Package.Ecosystem,
			&entry.Package.Namespace, &entry.Package.Name, &entry.Package.Version, &entry.Package.PURL,
			&entry.Package.CreatedAt, &entry.Package.UpdatedAt, &entry.ProjectCount, &entry.Occurrences,
			&entry.DirectCount, &entry.TransitiveCount, &projectsRaw, &entry.VulnCount, &sevRank, &entry.KEVExploited, &entry.LastUpdatedAt); err != nil {
			return nil, DependencyIndexSummary{}, 0, err
		}
		if entry.VulnCount > 0 {
			entry.MaxSeverity = severityFromRank(sevRank)
		}
		if unk := entry.Occurrences - entry.DirectCount - entry.TransitiveCount; unk > 0 {
			entry.UnknownCount = unk
		}
		entry.ProjectIDs, entry.ProjectNames = decodeProjectRefs(projectsRaw)
		out = append(out, entry)
	}
	return out, summary, total, rows.Err()
}

// DependencyPackagesFiltered lists package identities across the latest
// inventory snapshots with every exact version grouped into one row.
func (s *Store) DependencyPackagesFiltered(ctx context.Context, orgID uuid.UUID, filter DependencyIndexFilter) ([]DependencyPackageGroup, DependencyPackageIndexSummary, int, error) {
	base, err := s.buildDependencyIndexQuery(ctx, orgID, filter)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	groupOrderSQL, err := dependencyPackageOrderSQL(filter.Sort)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}

	summaryFilter := filter
	summaryFilter.Query = ""
	summaryFilter.ProjectID = nil
	summaryBase, err := s.buildDependencyIndexQuery(ctx, orgID, summaryFilter)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}

	summary := DependencyPackageIndexSummary{Ecosystems: []DependencyPackageEcosystemCount{}}
	ecoRows, err := s.pool.Query(ctx, summaryBase.baseCTE+`
		, grouped AS (
			SELECT ecosystem, namespace, name,
				COUNT(*)::int AS versions,
				COUNT(*) FILTER (WHERE vuln_count > 0)::int AS vuln_versions
			FROM enriched
			GROUP BY ecosystem, namespace, name
		)
		SELECT ecosystem, COUNT(*)::int AS packages,
			COALESCE(SUM(versions), 0)::int AS versions,
			COUNT(*) FILTER (WHERE vuln_versions > 0)::int AS vulnerable,
			COUNT(*) FILTER (WHERE versions > 1)::int AS sprawled
		FROM grouped
		GROUP BY ecosystem
		ORDER BY versions DESC, ecosystem ASC`, summaryBase.baseArgs...)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	for ecoRows.Next() {
		var ec DependencyPackageEcosystemCount
		if err := ecoRows.Scan(&ec.Ecosystem, &ec.Packages, &ec.Versions, &ec.Vulnerable, &ec.Sprawled); err != nil {
			ecoRows.Close()
			return nil, DependencyPackageIndexSummary{}, 0, err
		}
		summary.TotalPackages += ec.Packages
		summary.TotalVersions += ec.Versions
		summary.VulnerablePackages += ec.Vulnerable
		summary.SprawledPackages += ec.Sprawled
		summary.Ecosystems = append(summary.Ecosystems, ec)
	}
	if err := ecoRows.Err(); err != nil {
		ecoRows.Close()
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	ecoRows.Close()

	whereSQL := strings.Join(base.filteredConds, " AND ")
	havingSQL := ""
	if filter.SprawlOnly {
		havingSQL = " HAVING COUNT(*) > 1"
	}
	var total int
	countSQL := base.baseCTE + `
		SELECT COUNT(*)::int FROM (
			SELECT ecosystem, namespace, name
			FROM enriched
			WHERE ` + whereSQL + `
			GROUP BY ecosystem, namespace, name` + havingSQL + `
		) grouped`
	if err := s.pool.QueryRow(ctx, countSQL, base.filteredArgs...).Scan(&total); err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}

	pageArgs := append(append([]any(nil), base.filteredArgs...), limit, offset)
	limitPos := len(pageArgs) - 1
	offsetPos := len(pageArgs)
	rows, err := s.pool.Query(ctx, base.baseCTE+`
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
		FROM enriched
		WHERE `+whereSQL+`
		GROUP BY ecosystem, namespace, name`+havingSQL+`
		ORDER BY `+groupOrderSQL+`
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), pageArgs...)
	if err != nil {
		return nil, DependencyPackageIndexSummary{}, 0, err
	}

	groups := []DependencyPackageGroup{}
	for rows.Next() {
		var group DependencyPackageGroup
		var sevRank int
		if err := rows.Scan(&group.Ecosystem, &group.Namespace, &group.Name, &group.VersionCount,
			&group.ProjectCount, &group.Occurrences, &group.DirectCount, &group.TransitiveCount,
			&group.VulnCount, &sevRank, &group.KEVExploited, &group.LastUpdatedAt); err != nil {
			rows.Close()
			return nil, DependencyPackageIndexSummary{}, 0, err
		}
		if sevRank > 0 {
			group.MaxSeverity = severityFromRank(sevRank)
		}
		if unk := group.Occurrences - group.DirectCount - group.TransitiveCount; unk > 0 {
			group.UnknownCount = unk
		}
		group.Sprawled = group.VersionCount > 1
		group.Versions = []DependencyIndexEntry{}
		groups = append(groups, group)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, DependencyPackageIndexSummary{}, 0, err
	}
	rows.Close()

	if len(groups) > 0 {
		ecos := make([]string, len(groups))
		namespaces := make([]string, len(groups))
		names := make([]string, len(groups))
		for i, group := range groups {
			ecos[i] = group.Ecosystem
			namespaces[i] = group.Namespace
			names[i] = group.Name
		}
		versionArgs := append([]any(nil), base.filteredArgs...)
		ecoPos := len(versionArgs) + 1
		nsPos := ecoPos + 1
		namePos := ecoPos + 2
		versionArgs = append(versionArgs, ecos, namespaces, names)
		versionRows, err := s.pool.Query(ctx, base.baseCTE+`
			SELECT id, org_id, ecosystem, namespace, name, version, purl, created_at, updated_at,
				project_count, occurrences, direct_count, transitive_count, projects_json, vuln_count, max_sev_rank, kev_exploited, last_updated_at
			FROM enriched
			JOIN unnest($`+fmt.Sprint(ecoPos)+`::text[], $`+fmt.Sprint(nsPos)+`::text[], $`+fmt.Sprint(namePos)+`::text[]) AS keys(eco_key, ns_key, name_key)
				ON keys.eco_key = enriched.ecosystem AND keys.ns_key = enriched.namespace AND keys.name_key = enriched.name
			WHERE `+whereSQL+`
			ORDER BY ecosystem, namespace, name, project_count DESC, occurrences DESC, version ASC`, versionArgs...)
		if err != nil {
			return nil, DependencyPackageIndexSummary{}, 0, err
		}
		versionsByKey := map[string][]DependencyIndexEntry{}
		for versionRows.Next() {
			var entry DependencyIndexEntry
			var projectsRaw json.RawMessage
			var sevRank int
			if err := versionRows.Scan(&entry.Package.ID, &entry.Package.OrgID, &entry.Package.Ecosystem,
				&entry.Package.Namespace, &entry.Package.Name, &entry.Package.Version, &entry.Package.PURL,
				&entry.Package.CreatedAt, &entry.Package.UpdatedAt, &entry.ProjectCount, &entry.Occurrences,
				&entry.DirectCount, &entry.TransitiveCount, &projectsRaw, &entry.VulnCount, &sevRank, &entry.KEVExploited, &entry.LastUpdatedAt); err != nil {
				versionRows.Close()
				return nil, DependencyPackageIndexSummary{}, 0, err
			}
			if entry.VulnCount > 0 {
				entry.MaxSeverity = severityFromRank(sevRank)
			}
			if unk := entry.Occurrences - entry.DirectCount - entry.TransitiveCount; unk > 0 {
				entry.UnknownCount = unk
			}
			entry.ProjectIDs, entry.ProjectNames = decodeProjectRefs(projectsRaw)
			key := entry.Package.Ecosystem + "\x00" + entry.Package.Namespace + "\x00" + entry.Package.Name
			versionsByKey[key] = append(versionsByKey[key], entry)
		}
		if err := versionRows.Err(); err != nil {
			versionRows.Close()
			return nil, DependencyPackageIndexSummary{}, 0, err
		}
		versionRows.Close()
		for i := range groups {
			key := groups[i].Ecosystem + "\x00" + groups[i].Namespace + "\x00" + groups[i].Name
			versions := versionsByKey[key]
			if versions == nil {
				versions = []DependencyIndexEntry{}
			}
			groups[i].Versions = versions
			projects := map[uuid.UUID]struct{}{}
			for _, version := range versions {
				for _, projectID := range version.ProjectIDs {
					projects[projectID] = struct{}{}
				}
			}
			if len(projects) > 0 {
				groups[i].ProjectCount = len(projects)
			}
		}
	}
	return groups, summary, total, nil
}
