package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	packageurl "github.com/package-url/packageurl-go"
)

// PackageRiskRepository is one repository using a package version.
type PackageRiskRepository struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// PackageRiskVersion is one inventory version of a package with repositories.
type PackageRiskVersion struct {
	PURL          string                  `json:"purl"`
	Version       string                  `json:"version"`
	Ecosystem     string                  `json:"ecosystem"`
	Namespace     string                  `json:"namespace"`
	Name          string                  `json:"name"`
	ProjectCount  int                     `json:"project_count"`
	Occurrences   int                     `json:"occurrences"`
	VulnCount     int                     `json:"vuln_count"`
	MaxSeverity   string                  `json:"max_severity"`
	KEVExploited  bool                    `json:"kev_exploited"`
	Repositories  []PackageRiskRepository `json:"repositories"`
	LastUpdatedAt time.Time               `json:"last_updated_at"`
}

// PackageRiskInventory is the recorded inventory context for one package.
type PackageRiskInventory struct {
	Versions     []PackageRiskVersion    `json:"versions"`
	Repositories []PackageRiskRepository `json:"repositories"`
}

// ParsePackagePURL extracts package identity fields from a canonical PURL.
func ParsePackagePURL(raw string) (ecosystem, namespace, name, version string, ok bool) {
	parsed, err := packageurl.FromString(strings.TrimSpace(raw))
	if err != nil {
		return "", "", "", "", false
	}
	purl := parsed
	if err := purl.Normalize(); err != nil {
		return "", "", "", "", false
	}
	return strings.ToLower(purl.Type), purl.Namespace, purl.Name, purl.Version, true
}

// PackageRiskInventory returns recorded versions and repositories for the
// package identified by purl. It reuses the dependency index CTE so inventory
// snapshots, CI scan packages, vulnerability counts and project ACLs match the
// Dependencies page exactly.
func (s *Store) PackageRiskInventory(ctx context.Context, orgID uuid.UUID, purl string) (PackageRiskInventory, error) {
	out := PackageRiskInventory{Versions: []PackageRiskVersion{}, Repositories: []PackageRiskRepository{}}
	ecosystem, namespace, name, _, ok := ParsePackagePURL(purl)
	if !ok || ecosystem == "" || name == "" {
		return out, nil
	}
	baseCTE, args := s.buildDependencyPackagesBase(ctx, orgID)
	args = append(args, strings.TrimSpace(purl), ecosystem, strings.ToLower(name), strings.ToLower(namespace))
	purlPos := len(args) - 3
	ecoPos := len(args) - 2
	namePos := len(args) - 1
	nsPos := len(args)
	query := baseCTE + fmt.Sprintf(`
		SELECT ecosystem, namespace, name, version, purl, project_count, occurrences,
			vuln_count, max_sev_rank, kev_exploited, last_updated_at,
			COALESCE((
				SELECT jsonb_agg(jsonb_build_object('id', pr.id, 'name', pr.repo_full_name) ORDER BY pr.repo_full_name, pr.id)
				FROM projects pr WHERE pr.org_id=$1 AND pr.id = ANY(project_ids)
			), '[]'::jsonb) AS projects_json
		FROM enriched
		WHERE purl=$%d OR (lower(ecosystem)=$%d AND lower(name)=$%d AND lower(namespace)=$%d)
		ORDER BY project_count DESC, occurrences DESC, version ASC
		LIMIT 100`, purlPos, ecoPos, namePos, nsPos)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	byPURL := map[string]int{}
	repoSeen := map[uuid.UUID]bool{}
	for rows.Next() {
		var (
			row      PackageRiskVersion
			maxRank  int
			projects json.RawMessage
		)
		if err := rows.Scan(&row.Ecosystem, &row.Namespace, &row.Name, &row.Version, &row.PURL,
			&row.ProjectCount, &row.Occurrences, &row.VulnCount, &maxRank, &row.KEVExploited,
			&row.LastUpdatedAt, &projects); err != nil {
			return out, err
		}
		row.MaxSeverity = severityFromRank(maxRank)
		row.Repositories = []PackageRiskRepository{}
		if len(projects) > 0 {
			_ = json.Unmarshal(projects, &row.Repositories)
		}
		if len(row.Repositories) == 0 {
			row.Repositories = []PackageRiskRepository{}
		}
		if idx, exists := byPURL[row.PURL]; exists {
			// Same PURL can appear from both dependency snapshots and CI scans.
			existing := &out.Versions[idx]
			seen := map[uuid.UUID]bool{}
			for _, repo := range existing.Repositories {
				seen[repo.ID] = true
			}
			for _, repo := range row.Repositories {
				if !seen[repo.ID] {
					existing.Repositories = append(existing.Repositories, repo)
					seen[repo.ID] = true
				}
			}
			if row.ProjectCount > existing.ProjectCount {
				existing.ProjectCount = row.ProjectCount
			}
			existing.Occurrences += row.Occurrences
			if row.VulnCount > existing.VulnCount {
				existing.VulnCount = row.VulnCount
			}
			if row.LastUpdatedAt.After(existing.LastUpdatedAt) {
				existing.LastUpdatedAt = row.LastUpdatedAt
			}
			existing.KEVExploited = existing.KEVExploited || row.KEVExploited
		} else {
			byPURL[row.PURL] = len(out.Versions)
			out.Versions = append(out.Versions, row)
		}
		for _, repo := range row.Repositories {
			if !repoSeen[repo.ID] {
				repoSeen[repo.ID] = true
				out.Repositories = append(out.Repositories, repo)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	sortRepositories(out.Repositories)
	for i := range out.Versions {
		sortRepositories(out.Versions[i].Repositories)
	}
	return out, nil
}

func sortRepositories(repos []PackageRiskRepository) {
	for i := 1; i < len(repos); i++ {
		for j := i; j > 0; j-- {
			a, b := strings.ToLower(repos[j-1].Name), strings.ToLower(repos[j].Name)
			if a < b || (a == b && repos[j-1].ID.String() < repos[j].ID.String()) {
				break
			}
			repos[j-1], repos[j] = repos[j], repos[j-1]
		}
	}
}

// RiskyPackageFilter bounds the risky-packages board query.
type RiskyPackageFilter struct {
	Query    string
	SignalID string
	Limit    int
	Offset   int
}

// RiskyPackageSignal is the per-signal summary shown on the risky board.
type RiskyPackageSignal struct {
	SignalID      string     `json:"signal_id"`
	SignalVersion string     `json:"signal_version"`
	Severity      string     `json:"severity"`
	Confidence    string     `json:"confidence"`
	Title         string     `json:"title"`
	ObservedAt    time.Time  `json:"observed_at"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	EvidenceCount int        `json:"evidence_count"`
}

// RiskyPackage groups active package risk signals by subject PURL.
type RiskyPackage struct {
	SubjectKey    string               `json:"subject_key"`
	Ecosystem     string               `json:"ecosystem"`
	Namespace     string               `json:"namespace"`
	Name          string               `json:"name"`
	Version       string               `json:"version"`
	MaxSeverity   string               `json:"max_severity"`
	SignalCount   int                  `json:"signal_count"`
	EvidenceCount int                  `json:"evidence_count"`
	Signals       []RiskyPackageSignal `json:"signals"`
}

// RiskyPackageSummary counts grouped risky packages by worst severity.
type RiskyPackageSummary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

func riskRankSeverity(rank int) string {
	switch rank {
	case 5:
		return "critical"
	case 4:
		return "high"
	case 3:
		return "medium"
	case 2:
		return "low"
	default:
		return "unknown"
	}
}

// RiskyPackages returns active package risk-signal groups ordered by worst
// severity, signal count and subject key. Expired signals are excluded.
func (s *Store) RiskyPackages(ctx context.Context, orgID uuid.UUID, filter RiskyPackageFilter) ([]RiskyPackage, RiskyPackageSummary, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	conds := []string{
		"rs.org_id=$1",
		"rs.subject_type='package'",
		"(rs.expires_at IS NULL OR rs.expires_at > now())",
	}
	args := []any{orgID}
	if q := strings.TrimSpace(filter.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		conds = append(conds, fmt.Sprintf("lower(rs.subject_key) LIKE $%d", len(args)))
	}
	if signalID := strings.TrimSpace(filter.SignalID); signalID != "" {
		args = append(args, signalID)
		conds = append(conds, fmt.Sprintf("rs.signal_id=$%d", len(args)))
	}
	where := strings.Join(conds, " AND ")
	cte := `
		WITH filtered AS (
			SELECT rs.id, rs.subject_key, rs.signal_id, rs.signal_version, rs.severity, rs.confidence,
				rs.title, rs.observed_at, rs.expires_at,
				(SELECT count(*)::int FROM risk_signal_evidence e WHERE e.signal_id=rs.id) AS evidence_count
			FROM risk_signals rs
			WHERE ` + where + `
		), ranked AS (
			SELECT *, CASE lower(severity)
				WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1
			END AS severity_rank FROM filtered
		), grouped AS (
			SELECT subject_key,
				max(severity_rank)::int AS max_rank,
				count(*)::int AS signal_count,
				sum(evidence_count)::int AS evidence_count,
				jsonb_agg(jsonb_build_object(
					'signal_id', signal_id,
					'signal_version', signal_version,
					'severity', severity,
					'confidence', confidence,
					'title', title,
					'observed_at', observed_at,
					'expires_at', expires_at,
					'evidence_count', evidence_count
				) ORDER BY severity_rank DESC, signal_id ASC, signal_version ASC) AS signals
			FROM ranked
			GROUP BY subject_key
		)`
	summaryQuery := cte + `
		SELECT count(*)::int,
			count(*) FILTER (WHERE max_rank=5)::int,
			count(*) FILTER (WHERE max_rank=4)::int,
			count(*) FILTER (WHERE max_rank=3)::int,
			count(*) FILTER (WHERE max_rank=2)::int,
			count(*) FILTER (WHERE max_rank=1)::int
		FROM grouped`
	var summary RiskyPackageSummary
	if err := s.pool.QueryRow(ctx, summaryQuery, args...).Scan(
		&summary.Total, &summary.Critical, &summary.High, &summary.Medium, &summary.Low, &summary.Unknown,
	); err != nil {
		return nil, RiskyPackageSummary{}, 0, err
	}
	pageArgs := append(append([]any(nil), args...), limit, offset)
	query := cte + fmt.Sprintf(`
		SELECT subject_key, max_rank, signal_count, evidence_count, signals
		FROM grouped
		ORDER BY max_rank DESC, signal_count DESC, subject_key ASC
		LIMIT $%d OFFSET $%d`, len(pageArgs)-1, len(pageArgs))
	rows, err := s.pool.Query(ctx, query, pageArgs...)
	if err != nil {
		return nil, RiskyPackageSummary{}, 0, err
	}
	defer rows.Close()
	out := []RiskyPackage{}
	for rows.Next() {
		var (
			row     RiskyPackage
			maxRank int
			raw     []byte
		)
		if err := rows.Scan(&row.SubjectKey, &maxRank, &row.SignalCount, &row.EvidenceCount, &raw); err != nil {
			return nil, RiskyPackageSummary{}, 0, err
		}
		row.MaxSeverity = riskRankSeverity(maxRank)
		row.Signals = []RiskyPackageSignal{}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &row.Signals); err != nil {
				return nil, RiskyPackageSummary{}, 0, fmt.Errorf("decode risky package signals: %w", err)
			}
		}
		if ecosystem, namespace, name, version, ok := ParsePackagePURL(row.SubjectKey); ok {
			row.Ecosystem, row.Namespace, row.Name, row.Version = ecosystem, namespace, name, version
		}
		out = append(out, row)
	}
	return out, summary, summary.Total, rows.Err()
}

// ShieldEventSummary counts shield.decision audit events for an org.
type ShieldEventSummary struct {
	Total int `json:"total"`
	Allow int `json:"allow"`
	Warn  int `json:"warn"`
	Block int `json:"block"`
}

// ShieldEventSummary returns decision counts for all shield.decision audit rows.
func (s *Store) ShieldEventSummary(ctx context.Context, orgID uuid.UUID) (ShieldEventSummary, error) {
	var summary ShieldEventSummary
	err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int,
			count(*) FILTER (WHERE metadata->>'decision'='allow')::int,
			count(*) FILTER (WHERE metadata->>'decision'='warn')::int,
			count(*) FILTER (WHERE metadata->>'decision'='block')::int
		FROM audit_events
		WHERE org_id=$1 AND action='shield.decision'`, orgID).Scan(
		&summary.Total, &summary.Allow, &summary.Warn, &summary.Block,
	)
	return summary, err
}
