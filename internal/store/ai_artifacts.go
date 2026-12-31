package store

import (
	"context"
	"errors"

	"github.com/dvorinka/parcelot/internal/ai"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func (s *Store) CachedDraft(ctx context.Context, org, project, provider uuid.UUID, key string) (ai.Draft, bool, error) {
	var draft ai.Draft
	err := s.pool.QueryRow(ctx, `SELECT body,citations FROM ai_artifacts WHERE org_id=$1 AND project_id=$2 AND provider_id=$3 AND cache_key=$4 AND created_at>now()-interval '24 hours' ORDER BY created_at DESC LIMIT 1`, org, project, provider, key).Scan(&draft.Body, &draft.Citations)
	if errors.Is(err, pgx.ErrNoRows) {
		return ai.Draft{}, false, nil
	}
	return draft, err == nil, err
}

func (s *Store) SaveDraft(ctx context.Context, job Job, provider AIProvider, key string, draft ai.Draft) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO ai_artifacts(job_id,org_id,project_id,provider_id,cache_key,body,citations)
 SELECT j.id,j.org_id,j.project_id,p.id,$5,$6,$7 FROM jobs j JOIN ai_providers p ON p.org_id=j.org_id
 WHERE j.org_id=$1 AND j.project_id=$2 AND j.id=$3 AND p.id=$4 AND p.enabled AND p.updated_at=$8
 AND j.status='running' AND j.lease_owner=$9 AND j.attempts=$10
 ON CONFLICT(job_id) DO NOTHING`, job.OrgID, job.ProjectID, job.ID, provider.ID, key, draft.Body, draft.Citations, provider.UpdatedAt, job.LeaseOwner, job.Attempts)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrAIChanged
	}
	return nil
}

func (s *Store) JobDraft(ctx context.Context, job Job, key string) (ai.Draft, error) {
	var draft ai.Draft
	err := s.pool.QueryRow(ctx, `SELECT body,citations FROM ai_artifacts WHERE org_id=$1 AND project_id=$2 AND job_id=$3 AND cache_key=$4`, job.OrgID, job.ProjectID, job.ID, key).Scan(&draft.Body, &draft.Citations)
	if errors.Is(err, pgx.ErrNoRows) {
		return ai.Draft{}, ErrNotFound
	}
	return draft, err
}

func (s *Store) CanRequestAI(ctx context.Context, org, user uuid.UUID) (bool, error) {
	var allowed bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=$1 AND m.user_id=$2 AND m.role IN ('owner','admin') AND u.deactivated_at IS NULL)`, org, user).Scan(&allowed)
	return allowed, err
}
