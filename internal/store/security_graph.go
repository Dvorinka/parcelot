package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/secgraph"
)

// SecurityGraphFilter narrows SQL candidate selection before deterministic graph building.
type SecurityGraphFilter struct {
	ProjectID      *uuid.UUID
	Severity       string
	ReachableOnly  bool
	ProductionOnly bool
	KEVOnly        bool
	Owner          string
	Limit          int
}

// QuerySecurityGraph constructs a bounded, ACL-scoped parcelot.secgraph.v1 graph
// without Cartesian SQL joins by joining latest default-branch findings to
// pre-indexed image, deployment, runtime workload, attestation, and CODEOWNERS maps.
func (s *Store) QuerySecurityGraph(ctx context.Context, orgID uuid.UUID, f SecurityGraphFilter) (secgraph.Graph, error) {
	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	candidateLimit := limit * 4
	if candidateLimit < 200 {
		candidateLimit = 200
	}
	if candidateLimit > 1000 {
		candidateLimit = 1000
	}

	args := []any{orgID}
	projWhere := "p.org_id = $1 AND p.status = 'active'"
	if f.ProjectID != nil && *f.ProjectID != uuid.Nil {
		args = append(args, *f.ProjectID)
		projWhere += fmt.Sprintf(" AND p.id = $%d", len(args))
	} else {
		projWhere += " AND NOT p.hidden"
	}
	projWhere, args = appendProjectVisibilityFilter(ctx, "$1", "p.id", projWhere, args)

	findWhere := "TRUE"
	if f.ReachableOnly {
		findWhere += " AND f.reachability = 'reachable'"
	}
	if sev := strings.ToUpper(strings.TrimSpace(f.Severity)); sev != "" {
		switch sev {
		case "CRITICAL":
			findWhere += " AND upper(f.severity) = 'CRITICAL'"
		case "HIGH":
			findWhere += " AND upper(f.severity) IN ('CRITICAL','HIGH')"
		case "MEDIUM", "MODERATE":
			findWhere += " AND upper(f.severity) IN ('CRITICAL','HIGH','MEDIUM','MODERATE')"
		case "LOW":
			findWhere += " AND upper(f.severity) IN ('CRITICAL','HIGH','MEDIUM','MODERATE','LOW')"
		}
	}
	if f.KEVOnly {
		findWhere += " AND COALESCE(k.kev_exploited, false) = true"
	}
	args = append(args, candidateLimit)
	limitParam := len(args)

	query := fmt.Sprintf(`
		WITH visible_projects AS (
			SELECT p.id, p.name
			FROM projects p
			WHERE %s
		),
		latest_runs AS (
			SELECT DISTINCT ON (e.project_id)
				e.project_id, vp.name AS project_name, e.scan_run_id, e.scan_request_id
			FROM scan_evidence e
			JOIN visible_projects vp ON vp.id = e.project_id
			WHERE e.org_id = $1 AND e.scan_type = 'dependency-vulnerabilities' AND e.on_default_branch
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		),
		kev_flags AS (
			SELECT DISTINCT m.scan_finding_id, true AS kev_exploited
			FROM intelligence_matches m
			JOIN intelligence_items i ON i.id = m.intelligence_item_id AND i.kev_exploited
			WHERE m.org_id = $1
		)
		SELECT
			lr.project_id, lr.project_name, lr.scan_request_id,
			f.package_name, f.package_version, f.package_purl, f.ecosystem, f.source_path,
			f.vulnerability_id, f.severity, f.reachability, f.reachability_tier,
			COALESCE(k.kev_exploited, false) AS kev_exploited
		FROM latest_runs lr
		JOIN scan_findings f ON f.scan_run_id = lr.scan_run_id AND f.org_id = $1
		LEFT JOIN kev_flags k ON k.scan_finding_id = f.id
		WHERE %s
		ORDER BY
			COALESCE(k.kev_exploited, false) DESC,
			(f.reachability = 'reachable') DESC,
			CASE upper(f.severity)
				WHEN 'CRITICAL' THEN 4
				WHEN 'HIGH' THEN 3
				WHEN 'MEDIUM' THEN 2
				WHEN 'MODERATE' THEN 2
				WHEN 'LOW' THEN 1
				ELSE 0
			END DESC,
			f.id
		LIMIT $%d`, projWhere, findWhere, limitParam)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return secgraph.Graph{}, err
	}
	defer rows.Close()

	type findingRow struct {
		projectID       uuid.UUID
		projectName     string
		scanRequestID   uuid.UUID
		packageName     string
		packageVersion  string
		packagePURL     string
		ecosystem       string
		sourcePath      string
		vulnerabilityID string
		severity        string
		reachability    string
		reachTier       string
		kevExploited    bool
	}
	var findings []findingRow
	projectSet := map[uuid.UUID]bool{}
	for rows.Next() {
		var r findingRow
		if err := rows.Scan(
			&r.projectID, &r.projectName, &r.scanRequestID,
			&r.packageName, &r.packageVersion, &r.packagePURL, &r.ecosystem, &r.sourcePath,
			&r.vulnerabilityID, &r.severity, &r.reachability, &r.reachTier,
			&r.kevExploited,
		); err != nil {
			return secgraph.Graph{}, err
		}
		findings = append(findings, r)
		projectSet[r.projectID] = true
	}
	if err := rows.Err(); err != nil {
		return secgraph.Graph{}, err
	}
	if len(findings) == 0 {
		return secgraph.Build(nil, secgraph.Filter{
			Severity: f.Severity, ReachableOnly: f.ReachableOnly, ProductionOnly: f.ProductionOnly,
			KEVOnly: f.KEVOnly, Owner: f.Owner, Limit: limit,
		}, time.Now().UTC()), nil
	}

	// Pre-index project images, attestations, deployments, cluster workloads, and owners.
	type imageInfo struct {
		ref    string
		digest string
		status string
	}
	imgByProject := map[uuid.UUID]imageInfo{}
	attestByDigest := map[string]string{}

	arows, aerr := s.pool.Query(ctx, `
		SELECT subject_digest, status
		FROM artifact_attestations
		WHERE org_id = $1
		ORDER BY (status = 'verified') DESC, created_at DESC`, orgID)
	if aerr == nil {
		for arows.Next() {
			var digest, status string
			if err := arows.Scan(&digest, &status); err == nil {
				d := strings.ToLower(strings.TrimSpace(digest))
				if _, exists := attestByDigest[d]; !exists {
					attestByDigest[d] = status
				}
			}
		}
		arows.Close()
		_ = arows.Err()
	}

	irows, ierr := s.pool.Query(ctx, `
		SELECT project_id, repository, tag, digest
		FROM registry_image_digests
		WHERE org_id = $1 AND project_id IS NOT NULL
		ORDER BY resolved_at DESC`, orgID)
	if ierr == nil {
		for irows.Next() {
			var pid uuid.UUID
			var repo, tag, digest string
			if err := irows.Scan(&pid, &repo, &tag, &digest); err == nil && projectSet[pid] {
				if _, exists := imgByProject[pid]; !exists {
					ref := repo
					if tag != "" {
						ref += ":" + tag
					}
					d := strings.ToLower(strings.TrimSpace(digest))
					imgByProject[pid] = imageInfo{ref: ref, digest: d, status: attestByDigest[d]}
				}
			}
		}
		irows.Close()
		_ = irows.Err()
	}

	type depInfo struct {
		workload string
		env      string
		digest   string
		ref      string
	}
	depByProject := map[uuid.UUID]depInfo{}
	drows, derr := s.pool.Query(ctx, `
		SELECT project_id, workload, environment, image_digest, image_reference
		FROM deployments
		WHERE org_id = $1
		ORDER BY (environment = 'production') DESC, updated_at DESC`, orgID)
	if derr == nil {
		for drows.Next() {
			var pid uuid.UUID
			var w, env, digest, ref string
			if err := drows.Scan(&pid, &w, &env, &digest, &ref); err == nil && projectSet[pid] {
				if _, exists := depByProject[pid]; !exists {
					depByProject[pid] = depInfo{workload: w, env: env, digest: strings.ToLower(strings.TrimSpace(digest)), ref: ref}
				}
			}
		}
		drows.Close()
		_ = drows.Err()
	}

	type rtInfo struct {
		namespace string
		workload  string
		env       string
	}
	rtByDigest := map[string]rtInfo{}
	rtByRef := map[string]rtInfo{}
	wrows, werr := s.pool.Query(ctx, `
		SELECT namespace, workload, environment, digest, image_reference
		FROM cluster_workloads
		WHERE org_id = $1
		ORDER BY (environment = 'production') DESC, observed_at DESC`, orgID)
	if werr == nil {
		for wrows.Next() {
			var ns, wl, env, digest, ref string
			if err := wrows.Scan(&ns, &wl, &env, &digest, &ref); err == nil {
				info := rtInfo{namespace: ns, workload: wl, env: env}
				if d := strings.ToLower(strings.TrimSpace(digest)); d != "" {
					if _, ok := rtByDigest[d]; !ok {
						rtByDigest[d] = info
					}
				}
				if r := strings.ToLower(strings.TrimSpace(ref)); r != "" {
					if _, ok := rtByRef[r]; !ok {
						rtByRef[r] = info
					}
				}
			}
		}
		wrows.Close()
		_ = wrows.Err()
	}

	ownerRes, _ := s.NewOwnerResolver(ctx, orgID)

	records := make([]secgraph.ChainRecord, 0, len(findings))
	for _, fr := range findings {
		rec := secgraph.ChainRecord{
			ProjectID:        fr.projectID.String(),
			ProjectName:      fr.projectName,
			ScanRequestID:    fr.scanRequestID.String(),
			PackageName:      fr.packageName,
			PackageVersion:   fr.packageVersion,
			PackagePURL:      fr.packagePURL,
			Ecosystem:        fr.ecosystem,
			VulnerabilityID:  fr.vulnerabilityID,
			Severity:         fr.severity,
			Reachability:     fr.reachability,
			ReachabilityTier: fr.reachTier,
			KEVExploited:     fr.kevExploited,
		}
		if img, ok := imgByProject[fr.projectID]; ok {
			rec.ImageRef = img.ref
			rec.ImageDigest = img.digest
			rec.AttestationStatus = img.status
		}
		if dep, ok := depByProject[fr.projectID]; ok {
			rec.DeploymentName = dep.workload
			rec.DeploymentEnv = dep.env
			if rec.ImageDigest == "" && dep.digest != "" {
				rec.ImageDigest = dep.digest
				rec.ImageRef = dep.ref
				rec.AttestationStatus = attestByDigest[dep.digest]
			}
		}
		if rec.ImageDigest != "" {
			if rt, ok := rtByDigest[rec.ImageDigest]; ok {
				rec.RuntimeNamespace = rt.namespace
				rec.RuntimeWorkload = rt.workload
				if rec.DeploymentEnv == "" {
					rec.DeploymentEnv = rt.env
				}
			}
		}
		if rec.RuntimeWorkload == "" && rec.ImageRef != "" {
			if rt, ok := rtByRef[strings.ToLower(rec.ImageRef)]; ok {
				rec.RuntimeNamespace = rt.namespace
				rec.RuntimeWorkload = rt.workload
				if rec.DeploymentEnv == "" {
					rec.DeploymentEnv = rt.env
				}
			}
		}
		if ownerRes != nil {
			rec.Owner = ownerRes.Owner(fr.projectID, fr.sourcePath)
		}
		records = append(records, rec)
	}

	return secgraph.Build(records, secgraph.Filter{
		ReachableOnly:  f.ReachableOnly,
		ProductionOnly: f.ProductionOnly,
		KEVOnly:        f.KEVOnly,
		Owner:          f.Owner,
		Severity:       f.Severity,
		Limit:          limit,
	}, time.Now().UTC()), nil
}
