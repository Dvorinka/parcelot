package store

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const MaxClusterWorkloads = 500

var (
	imageRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?::[0-9]{1,5})?(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	imageTagPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	imageDigestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ParseClusterWorkloadImage parses a container image reference into repository,
// tag, and digest. Explicit digest/tag values are validated and must agree with
// any digest or tag carried in the reference.
func ParseClusterWorkloadImage(imageReference, explicitDigest, explicitTag string) (repository, tag, digest string, err error) {
	ref := strings.TrimSpace(imageReference)
	if ref == "" || len(ref) > 1024 {
		return "", "", "", fmt.Errorf("image_reference is required and must be at most 1024 characters")
	}
	if strings.ContainsAny(ref, " \t\r\n\x00") {
		return "", "", "", fmt.Errorf("image_reference contains whitespace or control characters")
	}
	if strings.Count(ref, "@") > 1 {
		return "", "", "", fmt.Errorf("image_reference contains more than one digest separator")
	}
	work := ref
	if at := strings.LastIndex(ref, "@"); at >= 0 {
		work = ref[:at]
		digest = strings.ToLower(strings.TrimSpace(ref[at+1:]))
		if !imageDigestPattern.MatchString(digest) {
			return "", "", "", fmt.Errorf("image_reference digest must be sha256:<64 hex>")
		}
	}
	work = strings.TrimSpace(work)
	lastSlash := strings.LastIndex(work, "/")
	if colon := strings.LastIndex(work, ":"); colon > lastSlash {
		tag = strings.TrimSpace(work[colon+1:])
		work = strings.TrimSpace(work[:colon])
		if tag == "" || !imageTagPattern.MatchString(tag) {
			return "", "", "", fmt.Errorf("image_reference tag is invalid")
		}
	}
	repository = strings.TrimSpace(work)
	if repository == "" || len(repository) > 512 || !imageRepositoryPattern.MatchString(repository) {
		return "", "", "", fmt.Errorf("image_reference repository is invalid")
	}
	if et := strings.TrimSpace(explicitTag); et != "" {
		if !imageTagPattern.MatchString(et) {
			return "", "", "", fmt.Errorf("tag is invalid")
		}
		if tag != "" && tag != et {
			return "", "", "", fmt.Errorf("tag conflicts with image_reference tag")
		}
		tag = et
	}
	if ed := strings.ToLower(strings.TrimSpace(explicitDigest)); ed != "" {
		if !imageDigestPattern.MatchString(ed) {
			return "", "", "", fmt.Errorf("digest must be sha256:<64 hex>")
		}
		if digest != "" && digest != ed {
			return "", "", "", fmt.Errorf("digest conflicts with image_reference digest")
		}
		digest = ed
	}
	return repository, tag, digest, nil
}

// ClusterWorkload is one live runtime workload image observed in a cluster.
type ClusterWorkload struct {
	ID             uuid.UUID `json:"id"`
	OrgID          uuid.UUID `json:"org_id"`
	Cluster        string    `json:"cluster"`
	Namespace      string    `json:"namespace"`
	Workload       string    `json:"workload"`
	Kind           string    `json:"kind"`
	ImageReference string    `json:"image_reference"`
	Repository     string    `json:"repository"`
	Tag            string    `json:"tag"`
	Digest         string    `json:"digest"`
	Environment    string    `json:"environment"`
	Node           string    `json:"node"`
	Source         string    `json:"source"`
	ObservedAt     time.Time `json:"observed_at"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

const clusterWorkloadCols = `id, org_id, cluster, namespace, workload, kind, image_reference,
	repository, tag, digest, environment, node, source, observed_at, created_at, updated_at`

func scanClusterWorkload(row interface{ Scan(...any) error }) (ClusterWorkload, error) {
	var w ClusterWorkload
	err := row.Scan(&w.ID, &w.OrgID, &w.Cluster, &w.Namespace, &w.Workload, &w.Kind,
		&w.ImageReference, &w.Repository, &w.Tag, &w.Digest, &w.Environment, &w.Node,
		&w.Source, &w.ObservedAt, &w.CreatedAt, &w.UpdatedAt)
	return w, err
}

// ClusterWorkloadInput is one validated workload row for a cluster sync.
type ClusterWorkloadInput struct {
	Namespace      string
	Workload       string
	Kind           string
	ImageReference string
	Repository     string
	Tag            string
	Digest         string
	Environment    string
	Node           string
	Source         string
	ObservedAt     time.Time
}

// ClusterWorkloadSyncResult reports the rows written and stale rows pruned by
// one full-snapshot sync.
type ClusterWorkloadSyncResult struct {
	Cluster     string            `json:"cluster"`
	SyncedCount int               `json:"synced_count"`
	PrunedCount int               `json:"pruned_count"`
	Workloads   []ClusterWorkload `json:"workloads"`
}

// SyncClusterWorkloads upserts one cluster snapshot snapshot atomically and,
// when prune is true, deletes rows of the same org/cluster/source that are not
// in the snapshot.
func (s *Store) SyncClusterWorkloads(ctx context.Context, orgID uuid.UUID, cluster, defaultSource string, prune bool, inputs []ClusterWorkloadInput) (ClusterWorkloadSyncResult, error) {
	cluster = strings.TrimSpace(cluster)
	if cluster == "" || len(cluster) > 128 || strings.ContainsAny(cluster, "\x00\r\n") {
		return ClusterWorkloadSyncResult{}, fmt.Errorf("cluster is required and must be 1-128 single-line characters")
	}
	defaultSource = strings.TrimSpace(defaultSource)
	if defaultSource == "" {
		defaultSource = "kubernetes"
	}
	if len(defaultSource) > 128 || strings.ContainsAny(defaultSource, "\x00\r\n") {
		return ClusterWorkloadSyncResult{}, fmt.Errorf("source must be 1-128 single-line characters")
	}
	if len(inputs) > MaxClusterWorkloads {
		return ClusterWorkloadSyncResult{}, fmt.Errorf("workloads cannot exceed %d entries", MaxClusterWorkloads)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ClusterWorkloadSyncResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Now().UTC()
	stored := make([]ClusterWorkload, 0, len(inputs))
	idsBySource := map[string][]uuid.UUID{}
	sourceOrder := []string{}
	seenSources := map[string]bool{}
	for _, in := range inputs {
		source := strings.TrimSpace(in.Source)
		if source == "" {
			source = defaultSource
		}
		env := strings.ToLower(strings.TrimSpace(in.Environment))
		if env == "" {
			env = "unknown"
		}
		observedAt := in.ObservedAt.UTC()
		if observedAt.IsZero() {
			observedAt = now
		}
		row, err := scanClusterWorkload(tx.QueryRow(ctx, `
			INSERT INTO cluster_workloads (org_id, cluster, namespace, workload, kind, image_reference,
				repository, tag, digest, environment, node, source, observed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (org_id, cluster, namespace, workload, kind, image_reference) DO UPDATE SET
				namespace=EXCLUDED.namespace,
				repository=EXCLUDED.repository,
				tag=EXCLUDED.tag,
				digest=EXCLUDED.digest,
				environment=EXCLUDED.environment,
				node=EXCLUDED.node,
				source=EXCLUDED.source,
				observed_at=EXCLUDED.observed_at,
				updated_at=now()
			RETURNING `+clusterWorkloadCols,
			orgID, cluster, strings.TrimSpace(in.Namespace), strings.TrimSpace(in.Workload),
			strings.TrimSpace(in.Kind), strings.TrimSpace(in.ImageReference), strings.TrimSpace(in.Repository),
			strings.TrimSpace(in.Tag), strings.ToLower(strings.TrimSpace(in.Digest)), env,
			strings.TrimSpace(in.Node), source, observedAt))
		if err != nil {
			return ClusterWorkloadSyncResult{}, err
		}
		stored = append(stored, row)
		idsBySource[source] = append(idsBySource[source], row.ID)
		if !seenSources[source] {
			seenSources[source] = true
			sourceOrder = append(sourceOrder, source)
		}
	}

	pruned := int64(0)
	if prune {
		if len(sourceOrder) == 0 {
			sourceOrder = append(sourceOrder, defaultSource)
		}
		for _, source := range sourceOrder {
			ids := idsBySource[source]
			if ids == nil {
				ids = []uuid.UUID{}
			}
			tag, err := tx.Exec(ctx, `
				DELETE FROM cluster_workloads
				WHERE org_id=$1 AND cluster=$2 AND source=$3
					AND NOT (id = ANY($4::uuid[]))`, orgID, cluster, source, ids)
			if err != nil {
				return ClusterWorkloadSyncResult{}, err
			}
			pruned += tag.RowsAffected()
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ClusterWorkloadSyncResult{}, err
	}
	return ClusterWorkloadSyncResult{
		Cluster:     cluster,
		SyncedCount: len(stored),
		PrunedCount: int(pruned),
		Workloads:   stored,
	}, nil
}

// ClusterWorkloadRow is a live workload enriched with its matched registry
// digest, linked project, and latest container-scan finding/KEV counts.
type ClusterWorkloadRow struct {
	ClusterWorkload
	MatchedDigest         string     `json:"matched_digest,omitempty"`
	MatchedTag            string     `json:"matched_tag,omitempty"`
	RegistryImageDigestID *uuid.UUID `json:"registry_image_digest_id,omitempty"`
	ProjectID             *uuid.UUID `json:"project_id,omitempty"`
	ProjectName           string     `json:"project_name,omitempty"`
	ScanRequestID         *uuid.UUID `json:"scan_request_id,omitempty"`
	ScanRunID             *uuid.UUID `json:"scan_run_id,omitempty"`
	FindingCount          int        `json:"finding_count"`
	KEVFindingCount       int        `json:"kev_finding_count"`
	KEVExploited          bool       `json:"kev_exploited"`
	MaxSeverity           string     `json:"max_severity,omitempty"`
}

// ClusterWorkloadFilter configures cluster workload list filtering and paging.
type ClusterWorkloadFilter struct {
	Cluster     string
	Environment string
	Limit       int
	Offset      int
}

type containerDigestFindingSummary struct {
	Digest          string
	ProjectID       uuid.UUID
	ProjectName     string
	ScanRequestID   uuid.UUID
	ScanRunID       uuid.UUID
	FindingCount    int
	KEVFindingCount int
	MaxSeverityRank int
	FinishedAt      time.Time
}

// visibleRegistryDigests returns registry digests in the org, honoring team
// project ACLs for rows linked to a project.
func (s *Store) visibleRegistryDigests(ctx context.Context, orgID uuid.UUID) ([]RegistryImageDigest, error) {
	where := "d.org_id=$1"
	args := []any{orgID}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "d.project_id", where, args)
	rows, err := s.pool.Query(ctx, `SELECT `+registryImageDigestCols+`
		FROM registry_image_digests d
		WHERE `+where+`
		ORDER BY d.resolved_at DESC, d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RegistryImageDigest{}
	for rows.Next() {
		d, err := scanRegistryImageDigest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) visibleProjectNames(ctx context.Context, orgID uuid.UUID) (map[uuid.UUID]string, error) {
	where := "p.org_id=$1"
	args := []any{orgID}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "p.id", where, args)
	rows, err := s.pool.Query(ctx, `SELECT p.id, p.repo_full_name FROM projects p WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// containerDigestSummaries aggregates latest default-branch container scan
// findings and KEV matches per (digest, visible project).
func (s *Store) containerDigestSummaries(ctx context.Context, orgID uuid.UUID, digests []string) (map[string][]containerDigestFindingSummary, error) {
	out := map[string][]containerDigestFindingSummary{}
	if len(digests) == 0 {
		return out, nil
	}
	where := `e.org_id=$1 AND e.on_default_branch
		AND e.scan_type='container-vulnerabilities'
		AND sr.org_id=$1 AND sr.target->>'kind'='container-image'
		AND sr.target->>'reference' = ANY($2)`
	args := []any{orgID, digests}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "e.project_id", where, args)
	rows, err := s.pool.Query(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (e.project_id, sr.target->>'reference')
				e.project_id, e.scan_run_id, e.scan_request_id,
				sr.target->>'reference' AS digest, e.finished_at
			FROM scan_evidence e
			JOIN scan_requests sr ON sr.id=e.scan_request_id
			WHERE `+where+`
			ORDER BY e.project_id, sr.target->>'reference', e.finished_at DESC, e.created_at DESC
		)
		SELECT l.digest, l.project_id, p.repo_full_name, l.scan_request_id, l.scan_run_id, l.finished_at,
			count(f.id)::int,
			count(f.id) FILTER (WHERE EXISTS (
				SELECT 1 FROM intelligence_matches m
				JOIN intelligence_items i ON i.id=m.intelligence_item_id AND i.org_id=$1
				WHERE m.org_id=$1 AND m.scan_finding_id=f.id AND i.kev_exploited
			))::int,
			COALESCE(max(CASE
				WHEN f.id IS NULL THEN 0
				WHEN upper(f.severity)='CRITICAL' THEN 5
				WHEN upper(f.severity)='HIGH' THEN 4
				WHEN upper(f.severity) IN ('MEDIUM','MODERATE') THEN 3
				WHEN upper(f.severity)='LOW' THEN 2
				ELSE 1 END), 0)::int
		FROM latest l
		JOIN projects p ON p.id=l.project_id
		LEFT JOIN scan_findings f ON f.scan_run_id=l.scan_run_id AND f.org_id=$1
		GROUP BY l.digest, l.project_id, p.repo_full_name, l.scan_request_id, l.scan_run_id, l.finished_at
		ORDER BY l.finished_at DESC, l.project_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s containerDigestFindingSummary
		if err := rows.Scan(&s.Digest, &s.ProjectID, &s.ProjectName, &s.ScanRequestID, &s.ScanRunID,
			&s.FinishedAt, &s.FindingCount, &s.KEVFindingCount, &s.MaxSeverityRank); err != nil {
			return nil, err
		}
		out[s.Digest] = append(out[s.Digest], s)
	}
	return out, rows.Err()
}

// ListClusterWorkloads lists org workloads with matched registry digests and
// linked container finding/KEV counts.
func (s *Store) ListClusterWorkloads(ctx context.Context, orgID uuid.UUID, filter ClusterWorkloadFilter) ([]ClusterWorkloadRow, int, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	args := []any{orgID}
	where := "org_id=$1"
	if cluster := strings.TrimSpace(filter.Cluster); cluster != "" {
		args = append(args, cluster)
		where += fmt.Sprintf(" AND cluster=$%d", len(args))
	}
	if env := strings.ToLower(strings.TrimSpace(filter.Environment)); env != "" {
		args = append(args, env)
		where += fmt.Sprintf(" AND environment=$%d", len(args))
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)::int FROM cluster_workloads WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any(nil), args...), limit, offset)
	limitPos := len(pageArgs) - 1
	offsetPos := len(pageArgs)
	rows, err := s.pool.Query(ctx, `SELECT `+clusterWorkloadCols+`
		FROM cluster_workloads
		WHERE `+where+`
		ORDER BY cluster, namespace, workload, kind, image_reference, id
		LIMIT $`+fmt.Sprint(limitPos)+` OFFSET $`+fmt.Sprint(offsetPos), pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ClusterWorkloadRow{}
	for rows.Next() {
		base, err := scanClusterWorkload(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, ClusterWorkloadRow{ClusterWorkload: base})
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) == 0 {
		return out, total, nil
	}

	digests, err := s.visibleRegistryDigests(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	matchedByRow := make([]*RegistryImageDigest, len(out))
	matchedDigestOrder := []string{}
	seenDigests := map[string]bool{}
	for i := range out {
		if d, ok := matchImageDigestRow(out[i].Digest, out[i].Repository, out[i].Tag, digests); ok {
			copy := d
			matchedByRow[i] = &copy
			if !seenDigests[copy.Digest] {
				seenDigests[copy.Digest] = true
				matchedDigestOrder = append(matchedDigestOrder, copy.Digest)
			}
		}
	}
	if len(matchedDigestOrder) == 0 {
		return out, total, nil
	}
	summaries, err := s.containerDigestSummaries(ctx, orgID, matchedDigestOrder)
	if err != nil {
		return nil, 0, err
	}
	var projectNames map[uuid.UUID]string
	for i := range out {
		md := matchedByRow[i]
		if md == nil {
			continue
		}
		out[i].MatchedDigest = md.Digest
		out[i].MatchedTag = md.Tag
		digestID := md.ID
		out[i].RegistryImageDigestID = &digestID
		list := summaries[md.Digest]
		var chosen *containerDigestFindingSummary
		if md.ProjectID != nil {
			for j := range list {
				if list[j].ProjectID == *md.ProjectID {
					chosen = &list[j]
					break
				}
			}
		}
		if chosen == nil && len(list) > 0 {
			chosen = &list[0]
		}
		if chosen != nil {
			projectID := chosen.ProjectID
			scanRequestID := chosen.ScanRequestID
			scanRunID := chosen.ScanRunID
			out[i].ProjectID = &projectID
			out[i].ProjectName = chosen.ProjectName
			out[i].ScanRequestID = &scanRequestID
			out[i].ScanRunID = &scanRunID
			out[i].FindingCount = chosen.FindingCount
			out[i].KEVFindingCount = chosen.KEVFindingCount
			out[i].KEVExploited = chosen.KEVFindingCount > 0
			if chosen.FindingCount > 0 {
				out[i].MaxSeverity = severityFromRank(chosen.MaxSeverityRank)
			}
			continue
		}
		if md.ProjectID != nil {
			if projectNames == nil {
				projectNames, err = s.visibleProjectNames(ctx, orgID)
				if err != nil {
					return nil, 0, err
				}
			}
			projectID := *md.ProjectID
			out[i].ProjectID = &projectID
			out[i].ProjectName = projectNames[projectID]
		}
	}
	return out, total, nil
}

// RuntimeKEVSummary holds bounded runtime-live workload correlation totals.
type RuntimeKEVSummary struct {
	Workloads      int        `json:"workloads"`
	MatchedDigests int        `json:"matched_digests"`
	KEVFindings    int        `json:"kev_findings"`
	LastSyncedAt   *time.Time `json:"last_synced_at,omitempty"`
	Sources        []string   `json:"sources,omitempty"`
}

// RuntimeKEVFinding is one KEV-matched container scan finding intersecting a
// running cluster workload digest.
type RuntimeKEVFinding struct {
	WorkloadID      uuid.UUID  `json:"workload_id"`
	Cluster         string     `json:"cluster"`
	Namespace       string     `json:"namespace"`
	Workload        string     `json:"workload"`
	Kind            string     `json:"kind"`
	Environment     string     `json:"environment"`
	ImageReference  string     `json:"image_reference"`
	ObservedAt      time.Time  `json:"observed_at"`
	MatchedDigest   string     `json:"matched_digest"`
	MatchedTag      string     `json:"matched_tag,omitempty"`
	ProjectID       *uuid.UUID `json:"project_id,omitempty"`
	ProjectName     string     `json:"project_name,omitempty"`
	ScanRequestID   uuid.UUID  `json:"scan_request_id"`
	ScanRunID       uuid.UUID  `json:"scan_run_id"`
	ScanFindingID   uuid.UUID  `json:"scan_finding_id"`
	VulnerabilityID string     `json:"vulnerability_id"`
	Summary         string     `json:"summary"`
	Severity        string     `json:"severity"`
	PackageName     string     `json:"package_name"`
	PackageVersion  string     `json:"package_version"`
	Ecosystem       string     `json:"ecosystem"`
	KEVExploited    bool       `json:"kev_exploited"`
	MaxEPSS         *float64   `json:"max_epss,omitempty"`
	KEVExternalIDs  []string   `json:"kev_external_ids"`
	ScanFinishedAt  time.Time  `json:"scan_finished_at"`
}

// RuntimeKEVReport returns runtime-live KEV correlation for the Board.
type RuntimeKEVReport struct {
	Summary   RuntimeKEVSummary   `json:"summary"`
	Findings  []RuntimeKEVFinding `json:"findings"`
	Truncated bool                `json:"truncated"`
}

type containerKEVFindingRow struct {
	Digest          string
	ProjectID       uuid.UUID
	ProjectName     string
	ScanRequestID   uuid.UUID
	ScanRunID       uuid.UUID
	FinishedAt      time.Time
	FindingID       uuid.UUID
	VulnerabilityID string
	Summary         string
	Severity        string
	PackageName     string
	PackageVersion  string
	Ecosystem       string
	MaxEPSS         *float64
	KEVExternalIDs  []string
	Total           int
}

func (s *Store) containerKEVFindings(ctx context.Context, orgID uuid.UUID, digests []string, limit int) ([]containerKEVFindingRow, int, error) {
	if len(digests) == 0 {
		return []containerKEVFindingRow{}, 0, nil
	}
	where := `e.org_id=$1 AND e.on_default_branch
		AND e.scan_type='container-vulnerabilities'
		AND sr.org_id=$1 AND sr.target->>'kind'='container-image'
		AND sr.target->>'reference' = ANY($2)`
	args := []any{orgID, digests}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "e.project_id", where, args)
	args = append(args, limit)
	limitPos := len(args)
	rows, err := s.pool.Query(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (e.project_id, sr.target->>'reference')
				e.project_id, e.scan_run_id, e.scan_request_id,
				sr.target->>'reference' AS digest, e.finished_at
			FROM scan_evidence e
			JOIN scan_requests sr ON sr.id=e.scan_request_id
			WHERE `+where+`
			ORDER BY e.project_id, sr.target->>'reference', e.finished_at DESC, e.created_at DESC
		)
		SELECT l.digest, l.project_id, p.repo_full_name, l.scan_request_id, l.scan_run_id, l.finished_at,
			f.id, f.vulnerability_id, f.summary, upper(f.severity), f.package_name, f.package_version, f.ecosystem,
			max(i.epss_score), array_agg(DISTINCT i.external_id ORDER BY i.external_id), count(*) OVER()::int
		FROM latest l
		JOIN projects p ON p.id=l.project_id
		JOIN scan_findings f ON f.scan_run_id=l.scan_run_id AND f.org_id=$1
		JOIN intelligence_matches m ON m.org_id=$1 AND m.scan_finding_id=f.id
		JOIN intelligence_items i ON i.id=m.intelligence_item_id AND i.org_id=$1 AND i.kev_exploited
		GROUP BY l.digest, l.project_id, p.repo_full_name, l.scan_request_id, l.scan_run_id, l.finished_at,
			f.id, f.vulnerability_id, f.summary, f.severity, f.package_name, f.package_version, f.ecosystem
		ORDER BY CASE upper(f.severity) WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4
				WHEN 'MEDIUM' THEN 3 WHEN 'MODERATE' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END DESC,
			max(i.epss_score) DESC NULLS LAST, f.vulnerability_id, l.digest, l.project_id, f.id
		LIMIT $`+fmt.Sprint(limitPos), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []containerKEVFindingRow{}
	total := 0
	for rows.Next() {
		var r containerKEVFindingRow
		if err := rows.Scan(&r.Digest, &r.ProjectID, &r.ProjectName, &r.ScanRequestID, &r.ScanRunID,
			&r.FinishedAt, &r.FindingID, &r.VulnerabilityID, &r.Summary, &r.Severity,
			&r.PackageName, &r.PackageVersion, &r.Ecosystem, &r.MaxEPSS, &r.KEVExternalIDs, &r.Total); err != nil {
			return nil, 0, err
		}
		total = r.Total
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// RuntimeKEVReport correlates runtime cluster workload digests with latest
// container scan findings that match KEV intelligence items.
func (s *Store) RuntimeKEVReport(ctx context.Context, orgID uuid.UUID, limit int) (RuntimeKEVReport, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	report := RuntimeKEVReport{
		Summary:  RuntimeKEVSummary{},
		Findings: []RuntimeKEVFinding{},
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int, max(observed_at),
			COALESCE(array_agg(DISTINCT source ORDER BY source) FILTER (WHERE source <> ''), '{}'::text[])
		FROM cluster_workloads WHERE org_id=$1`, orgID).
		Scan(&report.Summary.Workloads, &report.Summary.LastSyncedAt, &report.Summary.Sources); err != nil {
		return RuntimeKEVReport{}, err
	}
	if report.Summary.Workloads == 0 {
		return report, nil
	}
	digests, err := s.visibleRegistryDigests(ctx, orgID)
	if err != nil {
		return RuntimeKEVReport{}, err
	}
	type imageCombo struct{ repository, tag, digest string }
	comboRows, err := s.pool.Query(ctx, `
		SELECT DISTINCT repository, tag, digest
		FROM cluster_workloads WHERE org_id=$1`, orgID)
	if err != nil {
		return RuntimeKEVReport{}, err
	}
	combos := []imageCombo{}
	for comboRows.Next() {
		var c imageCombo
		if err := comboRows.Scan(&c.repository, &c.tag, &c.digest); err != nil {
			comboRows.Close()
			return RuntimeKEVReport{}, err
		}
		combos = append(combos, c)
	}
	if err := comboRows.Err(); err != nil {
		comboRows.Close()
		return RuntimeKEVReport{}, err
	}
	comboRows.Close()

	matchedDigests := []string{}
	matchedSet := map[string]bool{}
	matchedTags := map[string]string{}
	for _, c := range combos {
		if d, ok := matchImageDigestRow(c.digest, c.repository, c.tag, digests); ok {
			if !matchedSet[d.Digest] {
				matchedSet[d.Digest] = true
				matchedDigests = append(matchedDigests, d.Digest)
				matchedTags[d.Digest] = d.Tag
			}
		}
	}
	report.Summary.MatchedDigests = len(matchedDigests)
	if len(matchedDigests) == 0 {
		return report, nil
	}
	findingRows, totalFindings, err := s.containerKEVFindings(ctx, orgID, matchedDigests, limit)
	if err != nil {
		return RuntimeKEVReport{}, err
	}
	report.Summary.KEVFindings = totalFindings
	if len(findingRows) == 0 {
		return report, nil
	}

	// Resolve a representative workload for each matched digest.
	workloadRows, err := s.pool.Query(ctx, `SELECT `+clusterWorkloadCols+`
		FROM cluster_workloads WHERE org_id=$1
		ORDER BY observed_at DESC, created_at DESC, id LIMIT 5000`, orgID)
	if err != nil {
		return RuntimeKEVReport{}, err
	}
	workloadByDigest := map[string]ClusterWorkload{}
	for workloadRows.Next() {
		w, err := scanClusterWorkload(workloadRows)
		if err != nil {
			workloadRows.Close()
			return RuntimeKEVReport{}, err
		}
		if d, ok := matchImageDigestRow(w.Digest, w.Repository, w.Tag, digests); ok {
			if _, exists := workloadByDigest[d.Digest]; !exists {
				workloadByDigest[d.Digest] = w
			}
		}
	}
	if err := workloadRows.Err(); err != nil {
		workloadRows.Close()
		return RuntimeKEVReport{}, err
	}
	workloadRows.Close()

	for _, f := range findingRows {
		w := workloadByDigest[f.Digest]
		projectID := f.ProjectID
		externalIDs := f.KEVExternalIDs
		if externalIDs == nil {
			externalIDs = []string{}
		}
		report.Findings = append(report.Findings, RuntimeKEVFinding{
			WorkloadID:      w.ID,
			Cluster:         w.Cluster,
			Namespace:       w.Namespace,
			Workload:        w.Workload,
			Kind:            w.Kind,
			Environment:     w.Environment,
			ImageReference:  w.ImageReference,
			ObservedAt:      w.ObservedAt,
			MatchedDigest:   f.Digest,
			MatchedTag:      matchedTags[f.Digest],
			ProjectID:       &projectID,
			ProjectName:     f.ProjectName,
			ScanRequestID:   f.ScanRequestID,
			ScanRunID:       f.ScanRunID,
			ScanFindingID:   f.FindingID,
			VulnerabilityID: f.VulnerabilityID,
			Summary:         f.Summary,
			Severity:        f.Severity,
			PackageName:     f.PackageName,
			PackageVersion:  f.PackageVersion,
			Ecosystem:       f.Ecosystem,
			KEVExploited:    true,
			MaxEPSS:         f.MaxEPSS,
			KEVExternalIDs:  externalIDs,
			ScanFinishedAt:  f.FinishedAt,
		})
	}
	report.Truncated = totalFindings > len(report.Findings)
	return report, nil
}
