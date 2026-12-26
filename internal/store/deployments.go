package store

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/deployments"
)

// DeploymentRow is one workload/image deployment found in a repository's
// configuration, enriched with project metadata and any matched registry
// image digest.
type DeploymentRow struct {
	ID              uuid.UUID `json:"id"`
	OrgID           uuid.UUID `json:"org_id"`
	ProjectID       uuid.UUID `json:"project_id"`
	ProjectName     string    `json:"project_name"`
	RepoFullName    string    `json:"repo_full_name"`
	SourcePath      string    `json:"source_path"`
	Workload        string    `json:"workload"`
	Environment     string    `json:"environment"`
	ImageReference  string    `json:"image_reference"`
	ImageRepository string    `json:"image_repository"`
	ImageTag        string    `json:"image_tag"`
	ImageDigest     string    `json:"image_digest"`
	MatchedDigest   string    `json:"matched_digest,omitempty"`
	MatchedTag      string    `json:"matched_tag,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ConfigFile is one fetched immutable config blob from a repository snapshot.
type ConfigFile struct {
	Path       string
	ConfigType string
	Content    []byte
}

// SnapshotConfigFiles returns fetched Docker Compose and Kubernetes config
// blobs for a snapshot so deployment metadata can be extracted from content.
func (s *Store) SnapshotConfigFiles(ctx context.Context, orgID, snapshotID uuid.UUID) ([]ConfigFile, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT e.path, e.config_type, b.content
		FROM repository_file_entries e
		JOIN repository_snapshots sn ON sn.id = e.snapshot_id
		JOIN manifest_file_ingestions i ON i.file_entry_id = e.id
		JOIN repository_blobs b ON b.id = i.repository_blob_id
		WHERE e.snapshot_id=$1 AND sn.org_id=$2
			AND e.file_kind='config' AND e.config_type IN ('docker-compose','kubernetes')
			AND i.status='fetched'
		ORDER BY e.path`, snapshotID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigFile{}
	for rows.Next() {
		var f ConfigFile
		if err := rows.Scan(&f.Path, &f.ConfigType, &f.Content); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ReplaceProjectDeployments rewrites the deployment rows for one project.
func (s *Store) ReplaceProjectDeployments(ctx context.Context, orgID, projectID uuid.UUID, rows []deployments.Deployment) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM deployments WHERE org_id=$1 AND project_id=$2`, orgID, projectID); err != nil {
		return err
	}
	// Bounded simple inserts (configuration files produce a few dozen rows).
	if len(rows) > 2000 {
		rows = rows[:2000]
	}
	for _, row := range rows {
		if _, err := tx.Exec(ctx, `
			INSERT INTO deployments (org_id, project_id, source_path, workload, environment,
				image_reference, image_repository, image_tag, image_digest)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (project_id, source_path, workload, environment, image_reference) DO UPDATE SET
				image_repository=EXCLUDED.image_repository, image_tag=EXCLUDED.image_tag,
				image_digest=EXCLUDED.image_digest, updated_at=now()`,
			orgID, projectID, row.SourcePath, row.Workload, row.Environment,
			row.ImageReference, row.ImageRepository, row.ImageTag, row.ImageDigest); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ListDeployments returns deployments for an org ordered production first,
// then staging, development and unknown.
func (s *Store) ListDeployments(ctx context.Context, orgID uuid.UUID, environment string, projectID *uuid.UUID, limit, offset int) ([]DeploymentRow, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where := "d.org_id=$1"
	args := []any{orgID}
	if env := strings.ToLower(strings.TrimSpace(environment)); env != "" {
		args = append(args, env)
		where += " AND d.environment=$" + itoa(len(args))
	}
	if projectID != nil {
		args = append(args, *projectID)
		where += " AND d.project_id=$" + itoa(len(args))
	}
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM deployments d WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limitPos := len(args) + 1
	offsetPos := len(args) + 2
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.org_id, d.project_id, p.repo_full_name, d.source_path, d.workload,
			d.environment, d.image_reference, d.image_repository, d.image_tag, d.image_digest,
			d.created_at, d.updated_at
		FROM deployments d
		JOIN projects p ON p.id=d.project_id
		WHERE `+where+`
		ORDER BY CASE d.environment WHEN 'production' THEN 0 WHEN 'staging' THEN 1 WHEN 'development' THEN 2 ELSE 3 END,
			p.repo_full_name, d.source_path, d.workload, d.image_reference
		LIMIT $`+itoa(limitPos)+` OFFSET $`+itoa(offsetPos), queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []DeploymentRow{}
	for rows.Next() {
		var row DeploymentRow
		if err := rows.Scan(&row.ID, &row.OrgID, &row.ProjectID, &row.RepoFullName,
			&row.SourcePath, &row.Workload, &row.Environment, &row.ImageReference,
			&row.ImageRepository, &row.ImageTag, &row.ImageDigest, &row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, 0, err
		}
		row.ProjectName = row.RepoFullName
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) > 0 {
		digests, err := s.allRegistryDigests(ctx, orgID)
		if err != nil {
			return nil, 0, err
		}
		for i := range out {
			out[i].MatchedDigest, out[i].MatchedTag = matchDeploymentDigest(out[i], digests)
		}
	}
	return out, total, nil
}

func (s *Store) allRegistryDigests(ctx context.Context, orgID uuid.UUID) ([]RegistryImageDigest, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+registryImageDigestCols+` FROM registry_image_digests d WHERE d.org_id=$1 ORDER BY d.resolved_at DESC`, orgID)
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

func imageRepositoryMatches(a, b string) bool {
	a = strings.Trim(strings.ToLower(strings.TrimSpace(a)), "/")
	b = strings.Trim(strings.ToLower(strings.TrimSpace(b)), "/")
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	// Strip optional registry host from the deployment reference so
	// ghcr.io/acme/web links to registry repository acme/web.
	if idx := strings.Index(a, "/"); idx >= 0 && strings.Contains(a[:idx], ".") {
		if a[idx+1:] == b {
			return true
		}
	}
	if idx := strings.Index(b, "/"); idx >= 0 && strings.Contains(b[:idx], ".") {
		if b[idx+1:] == a {
			return true
		}
	}
	return false
}

// matchImageDigestRow finds a resolved registry digest matching an image
// reference: an explicit digest wins, otherwise repository and tag must match.
func matchImageDigestRow(imageDigest, imageRepository, imageTag string, digests []RegistryImageDigest) (RegistryImageDigest, bool) {
	if imageDigest != "" {
		for _, d := range digests {
			if strings.EqualFold(imageDigest, d.Digest) {
				return d, true
			}
		}
		return RegistryImageDigest{}, false
	}
	for _, d := range digests {
		if imageRepositoryMatches(imageRepository, d.Repository) &&
			(imageTag == "" || strings.EqualFold(imageTag, d.Tag)) {
			return d, true
		}
	}
	return RegistryImageDigest{}, false
}

// matchDeploymentDigest finds a resolved registry digest matching a deployment
// reference: an explicit digest wins, otherwise repository and tag must match.
func matchDeploymentDigest(dep DeploymentRow, digests []RegistryImageDigest) (digest, tag string) {
	if d, ok := matchImageDigestRow(dep.ImageDigest, dep.ImageRepository, dep.ImageTag, digests); ok {
		return d.Digest, d.Tag
	}
	return "", ""
}

// DeploymentRef is the compact deployment summary attached to registry image digests.
type DeploymentRef struct {
	ID          uuid.UUID `json:"id"`
	ProjectID   uuid.UUID `json:"project_id"`
	ProjectName string    `json:"project_name"`
	SourcePath  string    `json:"source_path"`
	Workload    string    `json:"workload"`
	Environment string    `json:"environment"`
}

func (s *Store) deploymentsForOrg(ctx context.Context, orgID uuid.UUID) ([]DeploymentRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.org_id, d.project_id, p.repo_full_name, d.source_path, d.workload,
			d.environment, d.image_reference, d.image_repository, d.image_tag, d.image_digest,
			d.created_at, d.updated_at
		FROM deployments d JOIN projects p ON p.id=d.project_id
		WHERE d.org_id=$1
		ORDER BY CASE d.environment WHEN 'production' THEN 0 WHEN 'staging' THEN 1 WHEN 'development' THEN 2 ELSE 3 END,
			p.repo_full_name, d.source_path, d.workload, d.image_reference`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeploymentRow{}
	for rows.Next() {
		var row DeploymentRow
		if err := rows.Scan(&row.ID, &row.OrgID, &row.ProjectID, &row.RepoFullName,
			&row.SourcePath, &row.Workload, &row.Environment, &row.ImageReference,
			&row.ImageRepository, &row.ImageTag, &row.ImageDigest, &row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, err
		}
		row.ProjectName = row.RepoFullName
		out = append(out, row)
	}
	return out, rows.Err()
}

// attachDeploymentRefs links deployments and environments to registry digests
// and orders production-linked digests first.
func (s *Store) attachDeploymentRefs(ctx context.Context, orgID uuid.UUID, digests []RegistryImageDigest) ([]RegistryImageDigest, error) {
	if len(digests) == 0 {
		return digests, nil
	}
	deps, err := s.deploymentsForOrg(ctx, orgID)
	if err != nil {
		return nil, err
	}
	envRank := map[string]int{"production": 0, "staging": 1, "development": 2, "unknown": 3}
	for i := range digests {
		seenEnv := map[string]bool{}
		envs := []string{}
		refs := []DeploymentRef{}
		for _, dep := range deps {
			if !deploymentMatchesDigest(dep, digests[i]) {
				continue
			}
			refs = append(refs, DeploymentRef{
				ID: dep.ID, ProjectID: dep.ProjectID, ProjectName: dep.ProjectName,
				SourcePath: dep.SourcePath, Workload: dep.Workload, Environment: dep.Environment,
			})
			if !seenEnv[dep.Environment] {
				seenEnv[dep.Environment] = true
				envs = append(envs, dep.Environment)
			}
		}
		sort.SliceStable(envs, func(a, b int) bool {
			ra, rb := envRank[envs[a]], envRank[envs[b]]
			if ra == rb {
				return envs[a] < envs[b]
			}
			return ra < rb
		})
		digests[i].Environments = envs
		digests[i].Deployments = refs
		digests[i].Production = seenEnv["production"]
	}
	sort.SliceStable(digests, func(a, b int) bool {
		return digests[a].Production && !digests[b].Production
	})
	return digests, nil
}

func deploymentMatchesDigest(dep DeploymentRow, digest RegistryImageDigest) bool {
	if dep.ImageDigest != "" {
		return strings.EqualFold(dep.ImageDigest, digest.Digest)
	}
	if !imageRepositoryMatches(dep.ImageRepository, digest.Repository) {
		return false
	}
	return dep.ImageTag == "" || strings.EqualFold(dep.ImageTag, digest.Tag)
}
