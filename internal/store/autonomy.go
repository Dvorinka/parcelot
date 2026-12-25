package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// AutonomySnapshot summarizes live org-scoped counts used by
// GET /api/v1/system/autonomy without leaking secrets or endpoints.
type AutonomySnapshot struct {
	OSVMirrorSyncedEcosystems int
	OSVMirrorRecords          int
	IntelSourcesTotal         int
	IntelSourcesSynced        int
	IntelItemsTotal           int
	ReleaseMetaCached         int
	ConnectionsActive         int
	GitHubConnections         int
	GitLabConnections         int
	SelfHostedGitConnections  int
	BitbucketAzureConnections int
	RegistryConnections       int
	OIDCProvidersEnabled      int
	SAMLProvidersEnabled      int
	SCIMTokensActive          int
	NotificationDestinations  int
	SIEMSinksEnabled          int
	ScanWorkersTotal          int
	ScanWorkersOnline         int
	UpdateWorkersTotal        int
	UpdateWorkersOnline       int
	AgentWorkersTotal         int
	AgentWorkersOnline        int
}

// AutonomySnapshot loads live platform-boundary counts in one PostgreSQL query.
func (s *Store) AutonomySnapshot(ctx context.Context, orgID uuid.UUID) (AutonomySnapshot, error) {
	var out AutonomySnapshot
	err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*)::int FROM osv_mirror_ecosystems WHERE status='succeeded' AND record_count > 0),
			(SELECT COALESCE(sum(record_count), 0)::int FROM osv_mirror_ecosystems),
			(SELECT count(*)::int FROM intelligence_sources WHERE org_id=$1),
			(SELECT count(*)::int FROM intelligence_sources WHERE org_id=$1 AND status='succeeded' AND item_count > 0),
			(SELECT COALESCE(sum(item_count), 0)::int FROM intelligence_sources WHERE org_id=$1),
			(SELECT count(*)::int FROM package_release_meta),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status <> 'disconnected'),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status <> 'disconnected' AND provider IN ('github','github-pat')),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status <> 'disconnected' AND provider = 'gitlab'),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status <> 'disconnected' AND provider IN ('gitea','forgejo','git')),
			(SELECT count(*)::int FROM connections WHERE org_id=$1 AND status <> 'disconnected' AND provider IN ('bitbucket','azuredevops')),
			(SELECT count(*)::int FROM registry_connections WHERE org_id=$1),
			(SELECT count(*)::int FROM oidc_providers WHERE org_id=$1 AND enabled),
			(SELECT count(*)::int FROM saml_providers WHERE org_id=$1 AND enabled),
			(SELECT count(*)::int FROM scim_tokens WHERE org_id=$1 AND revoked_at IS NULL),
			(SELECT count(*)::int FROM notification_destinations WHERE org_id=$1 AND enabled),
			(SELECT count(*)::int FROM siem_sinks WHERE org_id=$1 AND enabled),
			(SELECT count(*)::int FROM scan_workers WHERE org_id=$1 AND status <> 'disabled'),
			(SELECT count(*)::int FROM scan_workers WHERE org_id=$1 AND status = 'online'),
			(SELECT count(*)::int FROM update_workers WHERE org_id=$1 AND status <> 'disabled'),
			(SELECT count(*)::int FROM update_workers WHERE org_id=$1 AND status = 'online'),
			(SELECT count(*)::int FROM agent_workers WHERE org_id=$1 AND status <> 'disabled'),
			(SELECT count(*)::int FROM agent_workers WHERE org_id=$1 AND status = 'online')`,
		orgID,
	).Scan(
		&out.OSVMirrorSyncedEcosystems,
		&out.OSVMirrorRecords,
		&out.IntelSourcesTotal,
		&out.IntelSourcesSynced,
		&out.IntelItemsTotal,
		&out.ReleaseMetaCached,
		&out.ConnectionsActive,
		&out.GitHubConnections,
		&out.GitLabConnections,
		&out.SelfHostedGitConnections,
		&out.BitbucketAzureConnections,
		&out.RegistryConnections,
		&out.OIDCProvidersEnabled,
		&out.SAMLProvidersEnabled,
		&out.SCIMTokensActive,
		&out.NotificationDestinations,
		&out.SIEMSinksEnabled,
		&out.ScanWorkersTotal,
		&out.ScanWorkersOnline,
		&out.UpdateWorkersTotal,
		&out.UpdateWorkersOnline,
		&out.AgentWorkersTotal,
		&out.AgentWorkersOnline,
	)
	if err != nil {
		return AutonomySnapshot{}, fmt.Errorf("autonomy snapshot: %w", err)
	}
	return out, nil
}
