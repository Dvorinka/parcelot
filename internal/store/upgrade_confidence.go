package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dvorinka/parcelot/internal/upgradeconfidence"
)

// OtherRepositoryRecord is one factual record tying the same package upgrade
// to another tracked repository. Status "merged" means a tracked pull request
// was observed merged; status "pr_opened" means a tracked update request opened
// a pull request, which is not evidence that it merged.
type OtherRepositoryRecord struct {
	ProjectID    uuid.UUID  `json:"project_id"`
	RepoFullName string     `json:"repo_full_name"`
	Status       string     `json:"status"` // merged or pr_opened
	PRURL        string     `json:"pr_url"`
	RecordedAt   *time.Time `json:"recorded_at"`
	Source       string     `json:"source"` // github_automation_items or update_requests
}

// UpgradeConfidenceFacts bundles the factual signals for one upgrade: semver
// distance, target release age, and same-upgrade evidence from other tracked
// repositories. Every field is a fact; unknown stays zero/nil, never an
// invented score.
type UpgradeConfidenceFacts struct {
	Ecosystem         string                           `json:"ecosystem"`
	PackageName       string                           `json:"package_name"`
	FromVersion       string                           `json:"from_version"`
	ToVersion         string                           `json:"to_version"`
	SemverDistance    upgradeconfidence.SemverDistance `json:"semver_distance"`
	ReleaseAge        *upgradeconfidence.ReleaseInfo   `json:"release_age"`
	OtherRepositories []OtherRepositoryRecord          `json:"other_repositories"`
}

// GetCachedReleaseInfo returns the cached registry release timestamp for one
// package version, or nil when no cache row exists.
func (s *Store) GetCachedReleaseInfo(ctx context.Context, ecosystem, packageName, version string) (*upgradeconfidence.ReleaseInfo, error) {
	var releasedAt *time.Time
	var source string
	err := s.pool.QueryRow(ctx, `
		SELECT released_at, source FROM package_release_meta
		WHERE ecosystem=$1 AND package_name=$2 AND version=$3`,
		strings.ToLower(strings.TrimSpace(ecosystem)),
		strings.TrimSpace(packageName),
		strings.TrimSpace(version),
	).Scan(&releasedAt, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &upgradeconfidence.ReleaseInfo{
		Ecosystem:   ecosystem,
		PackageName: packageName,
		Version:     version,
		ReleasedAt:  releasedAt,
		Source:      source,
	}, nil
}

// CacheReleaseInfo upserts a registry release timestamp into the cache.
func (s *Store) CacheReleaseInfo(ctx context.Context, info upgradeconfidence.ReleaseInfo) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO package_release_meta (ecosystem, package_name, version, released_at, source, fetched_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (ecosystem, package_name, version)
		DO UPDATE SET released_at=EXCLUDED.released_at, source=EXCLUDED.source, fetched_at=now()`,
		strings.ToLower(strings.TrimSpace(info.Ecosystem)),
		strings.TrimSpace(info.PackageName),
		strings.TrimSpace(info.Version),
		info.ReleasedAt,
		info.Source,
	)
	return err
}

// FindOtherRepositories returns other visible tracked repositories in the same
// org with factual evidence for the same (ecosystem, package_name,
// target_version) upgrade: pulled-request automation records observed as
// merged, and update requests whose plan opened a pull request.
func (s *Store) FindOtherRepositories(ctx context.Context, orgID uuid.UUID, ecosystem, packageName, targetVersion string, excludeProjectID *uuid.UUID) ([]OtherRepositoryRecord, error) {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	name := strings.TrimSpace(packageName)
	ver := strings.TrimSpace(targetVersion)
	if eco == "" || name == "" || ver == "" || orgID == uuid.Nil {
		return []OtherRepositoryRecord{}, nil
	}

	out := []OtherRepositoryRecord{}
	seen := map[string]bool{}
	add := func(r OtherRepositoryRecord) {
		key := r.ProjectID.String() + "|" + r.Status
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}

	// Source 1: update requests whose apply opened a pull request, matching
	// either lockfile-regen target patches or Renovate plan candidates.
	args := []any{orgID, eco, name, ver}
	where := `ur.org_id=$1 AND ur.status='pr_opened' AND (
		EXISTS (
			SELECT 1 FROM jsonb_array_elements(COALESCE(ur.target_patches, '[]'::jsonb)) tp
			WHERE lower(tp->>'ecosystem')=$2
				AND tp->>'package_name'=$3
				AND tp->>'target_version'=$4
		) OR EXISTS (
			SELECT 1 FROM jsonb_array_elements(COALESCE(ur.plan_payload->'candidates', '[]'::jsonb)) pc
			WHERE lower(pc->>'ecosystem')=$2
				AND pc->>'package_name'=$3
				AND pc->>'to_version'=$4
		)
	)`
	if excludeProjectID != nil {
		args = append(args, *excludeProjectID)
		where += ` AND ur.project_id <> $5`
	}
	where, args = appendProjectVisibilityFilter(ctx, "$1", "ur.project_id", where, args)
	rows, err := s.pool.Query(ctx, `
		SELECT ur.project_id, p.repo_full_name, ur.status, ur.pr_url, ur.updated_at
		FROM update_requests ur
		JOIN projects p ON p.id = ur.project_id
		WHERE `+where+`
		ORDER BY ur.updated_at DESC
		LIMIT 20`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r OtherRepositoryRecord
		var updatedAt time.Time
		if err := rows.Scan(&r.ProjectID, &r.RepoFullName, &r.Status, &r.PRURL, &updatedAt); err != nil {
			return nil, err
		}
		r.RecordedAt = &updatedAt
		r.Source = "update_requests"
		add(r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Source 2: tracked security pull requests observed in the merged state.
	args2 := []any{orgID, eco, name, ver}
	where2 := `gai.org_id=$1 AND gai.kind='pull_request' AND gai.status='merged'
		AND lower(gai.ecosystem)=$2
		AND gai.package_name=$3
		AND gai.target_version=$4`
	if excludeProjectID != nil {
		args2 = append(args2, *excludeProjectID)
		where2 += ` AND gai.project_id <> $5`
	}
	where2, args2 = appendProjectVisibilityFilter(ctx, "$1", "gai.project_id", where2, args2)
	rows2, err := s.pool.Query(ctx, `
		SELECT gai.project_id, p.repo_full_name, gai.status, gai.external_url, gai.closed_at
		FROM github_automation_items gai
		JOIN projects p ON p.id = gai.project_id
		WHERE `+where2+`
		ORDER BY gai.closed_at DESC NULLS LAST, gai.updated_at DESC
		LIMIT 20`, args2...)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()
	for rows2.Next() {
		var r OtherRepositoryRecord
		if err := rows2.Scan(&r.ProjectID, &r.RepoFullName, &r.Status, &r.PRURL, &r.RecordedAt); err != nil {
			return nil, err
		}
		r.Source = "github_automation_items"
		add(r)
	}
	if err := rows2.Err(); err != nil {
		return nil, err
	}

	return out, nil
}

// UpgradeConfidenceFacts assembles all factual signals for one upgrade
// (ecosystem, package, from_version -> to_version). Release age is read from
// the cache only; the caller decides whether to fetch and cache a missing row.
// Other-repository evidence excludes excludeProjectID when non-nil.
func (s *Store) UpgradeConfidenceFacts(ctx context.Context, orgID uuid.UUID, ecosystem, packageName, fromVersion, toVersion string, excludeProjectID *uuid.UUID) (UpgradeConfidenceFacts, error) {
	facts := UpgradeConfidenceFacts{
		Ecosystem:         ecosystem,
		PackageName:       packageName,
		FromVersion:       fromVersion,
		ToVersion:         toVersion,
		SemverDistance:    upgradeconfidence.ComputeSemverDistance(fromVersion, toVersion),
		OtherRepositories: []OtherRepositoryRecord{},
	}

	release, err := s.GetCachedReleaseInfo(ctx, ecosystem, packageName, toVersion)
	if err != nil {
		return facts, err
	}
	facts.ReleaseAge = release

	other, err := s.FindOtherRepositories(ctx, orgID, ecosystem, packageName, toVersion, excludeProjectID)
	if err != nil {
		return facts, err
	}
	facts.OtherRepositories = other

	return facts, nil
}
