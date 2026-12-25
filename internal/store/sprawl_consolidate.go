package store

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// SprawlConsolidationCandidate is one repository currently using an older
// version of a package than a requested target version.
type SprawlConsolidationCandidate struct {
	ProjectID    uuid.UUID
	RepoFullName string
	Versions     []string
	SourcePaths  []string
}

// SprawlConsolidationFilter selects the package identity and optional project
// subset used to find repositories lagging behind TargetVersion.
type SprawlConsolidationFilter struct {
	Ecosystem     string
	PackageName   string
	Namespace     string
	TargetVersion string
	ProjectIDs    []uuid.UUID
	Limit         int
}

var versionNumberPattern = regexp.MustCompile(`\d+`)

// ComparePackageVersions orders version strings by their numeric components,
// matching the Dependencies page comparison fallback for non-semver strings.
func ComparePackageVersions(a, b string) int {
	pa := versionNumberPattern.FindAllString(a, -1)
	pb := versionNumberPattern.FindAllString(b, -1)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(pa) {
			av, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			bv, _ = strconv.Atoi(pb[i])
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	na := strings.TrimPrefix(strings.TrimSpace(a), "v")
	nb := strings.TrimPrefix(strings.TrimSpace(b), "v")
	return strings.Compare(strings.ToLower(na), strings.ToLower(nb))
}

// SprawlConsolidationCandidates resolves visible active repositories whose
// latest inventory snapshot uses a package version older than TargetVersion.
// It returns at most Limit candidates and reports whether more were truncated.
func (s *Store) SprawlConsolidationCandidates(ctx context.Context, orgID uuid.UUID, filter SprawlConsolidationFilter) ([]SprawlConsolidationCandidate, bool, error) {
	ecosystem := normalizePortfolioEcosystemFilter(filter.Ecosystem)
	if ecosystem == "" {
		return nil, false, fmt.Errorf("ecosystem is required")
	}
	name := strings.ToLower(strings.TrimSpace(filter.PackageName))
	if name == "" {
		return nil, false, fmt.Errorf("package_name is required")
	}
	target := strings.TrimSpace(filter.TargetVersion)
	if target == "" {
		return nil, false, fmt.Errorf("target_version is required")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}

	args := []any{orgID, ecosystem, name}
	where := `o.org_id=$1
		AND pr.org_id=$1
		AND ` + normalizedEcosystemSQLExpr("p.ecosystem") + `=$2
		AND lower(p.name)=$3`
	if ns := strings.ToLower(strings.TrimSpace(filter.Namespace)); ns != "" {
		args = append(args, ns)
		where += fmt.Sprintf(" AND lower(p.namespace)=$%d", len(args))
	}
	if len(filter.ProjectIDs) > 0 {
		args = append(args, filter.ProjectIDs)
		where += fmt.Sprintf(" AND o.project_id = ANY($%d)", len(args))
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "o.project_id", where, args)

	rows, err := s.pool.Query(ctx, `
		WITH latest_snap AS (
			SELECT DISTINCT ON (project_id) id, project_id
			FROM repository_snapshots
			WHERE org_id=$1
			ORDER BY project_id, created_at DESC
		)
		SELECT o.project_id, pr.repo_full_name, p.version, rfe.path
		FROM dependency_occurrences o
		JOIN latest_snap ls ON ls.id=o.snapshot_id AND ls.project_id=o.project_id
		JOIN dependency_packages p ON p.id=o.dependency_package_id
		JOIN projects pr ON pr.id=o.project_id
		JOIN repository_file_entries rfe ON rfe.id=o.file_entry_id
		WHERE `+where+`
		ORDER BY pr.repo_full_name, o.project_id, p.version, rfe.path`, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	candidates := []SprawlConsolidationCandidate{}
	indexByProject := map[uuid.UUID]int{}
	versionsByProject := map[uuid.UUID]map[string]bool{}
	pathsByProject := map[uuid.UUID]map[string]bool{}
	truncated := false
	for rows.Next() {
		var projectID uuid.UUID
		var repoFullName, version, sourcePath string
		if err := rows.Scan(&projectID, &repoFullName, &version, &sourcePath); err != nil {
			return nil, false, err
		}
		if version == "" || ComparePackageVersions(version, target) >= 0 {
			continue
		}
		if _, seen := indexByProject[projectID]; !seen {
			if len(candidates) >= limit {
				truncated = true
				break
			}
			indexByProject[projectID] = len(candidates)
			versionsByProject[projectID] = map[string]bool{}
			pathsByProject[projectID] = map[string]bool{}
			candidates = append(candidates, SprawlConsolidationCandidate{
				ProjectID: projectID, RepoFullName: repoFullName,
			})
		}
		versionsByProject[projectID][version] = true
		if sourcePath != "" {
			pathsByProject[projectID][sourcePath] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	for i := range candidates {
		id := candidates[i].ProjectID
		versions := make([]string, 0, len(versionsByProject[id]))
		for v := range versionsByProject[id] {
			versions = append(versions, v)
		}
		sort.Slice(versions, func(a, b int) bool {
			if c := ComparePackageVersions(versions[a], versions[b]); c != 0 {
				return c < 0
			}
			return versions[a] < versions[b]
		})
		candidates[i].Versions = versions
		paths := make([]string, 0, len(pathsByProject[id]))
		for p := range pathsByProject[id] {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		candidates[i].SourcePaths = paths
	}
	return candidates, truncated, nil
}
