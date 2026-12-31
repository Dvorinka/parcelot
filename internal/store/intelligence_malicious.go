package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MaliciousFeedSourceItems is one source's malicious-package snapshot for
// air-gap export.
type MaliciousFeedSourceItems struct {
	Source            IntelligenceSource
	Items             []IntelligenceItemInput
	ExportedItemCount int
	Subset            bool
}

// MaliciousFeedSnapshot carries malicious-package items across mirrors with
// their source provenance for offline bundle export.
type MaliciousFeedSnapshot struct {
	Sources []MaliciousFeedSourceItems
}

// MaliciousFeedSnapshot reads malicious-package items from the requested
// synced mirrors. Small mirrors export completely; large mirrors export only
// exact MAL-* entries (marked subset=true) so an air-gap bundle stays bounded.
func (s *Store) MaliciousFeedSnapshot(ctx context.Context, orgID uuid.UUID, sourceKeys, exportAllKeys []string, maxFullItems int) (MaliciousFeedSnapshot, error) {
	if maxFullItems <= 0 {
		maxFullItems = 10000
	}
	sourceSet := map[string]bool{}
	for _, key := range sourceKeys {
		sourceSet[strings.TrimSpace(key)] = true
	}
	allSet := map[string]bool{}
	for _, key := range exportAllKeys {
		allSet[strings.TrimSpace(key)] = true
	}
	sources, err := s.IntelligenceSources(ctx, orgID)
	if err != nil {
		return MaliciousFeedSnapshot{}, err
	}
	snapshot := MaliciousFeedSnapshot{}
	for _, source := range sources {
		if !sourceSet[source.Key] || source.ItemCount <= 0 {
			continue
		}
		exportAll := allSet[source.Key] || source.ItemCount <= maxFullItems
		query := `SELECT external_id, aliases, cwes, epss_score, epss_percentile, kev_exploited,
			vendor_project, product, vulnerability_name, required_action, notes, evidence_url,
			reference_urls, date_added, due_date, raw, raw_sha256, upstream_modified_at
			FROM intelligence_items WHERE org_id=$1 AND source_id=$2`
		if !exportAll {
			query += ` AND (UPPER(external_id) LIKE 'MAL-%' OR EXISTS (SELECT 1 FROM unnest(aliases) a WHERE UPPER(a) LIKE 'MAL-%'))`
		}
		query += ` ORDER BY external_id LIMIT 200001`
		rows, err := s.pool.Query(ctx, query, orgID, source.ID)
		if err != nil {
			return MaliciousFeedSnapshot{}, err
		}
		items := []IntelligenceItemInput{}
		for rows.Next() {
			var item IntelligenceItemInput
			var raw []byte
			if err := rows.Scan(&item.ExternalID, &item.Aliases, &item.CWEs, &item.EPSSScore, &item.EPSSPercentile,
				&item.KEVExploited, &item.VendorProject, &item.Product, &item.VulnerabilityName,
				&item.RequiredAction, &item.Notes, &item.EvidenceURL, &item.ReferenceURLs,
				&item.DateAdded, &item.DueDate, &raw, &item.RawSHA256, &item.UpstreamModifiedAt); err != nil {
				rows.Close()
				return MaliciousFeedSnapshot{}, err
			}
			item.Raw = json.RawMessage(raw)
			items = append(items, item)
			if len(items) > 200000 {
				rows.Close()
				return MaliciousFeedSnapshot{}, fmt.Errorf("malicious feed source %s exceeds export row bound", source.Key)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return MaliciousFeedSnapshot{}, err
		}
		rows.Close()
		if len(items) == 0 {
			continue
		}
		snapshot.Sources = append(snapshot.Sources, MaliciousFeedSourceItems{
			Source: source, Items: items, ExportedItemCount: len(items),
			Subset: len(items) != source.ItemCount,
		})
	}
	return snapshot, nil
}

// ImportMaliciousFeedSource merges verified malicious-feed items into one
// source. Full snapshots replace the source mirror exactly; subsets upsert
// malicious entries while preserving any existing non-malicious mirror rows.
func (s *Store) ImportMaliciousFeedSource(ctx context.Context, orgID, sourceID uuid.UUID, items []IntelligenceItemInput, subset bool, rawSHA, revision string) (int, error) {
	if sourceID == uuid.Nil || len(items) == 0 {
		return 0, fmt.Errorf("%w: malicious feed import requires a source and at least one item", ErrInvalid)
	}
	for i, item := range items {
		if strings.TrimSpace(item.ExternalID) == "" || len(item.Raw) == 0 || len(item.RawSHA256) != 64 || !json.Valid(item.Raw) {
			return 0, fmt.Errorf("%w: malicious feed item %d is missing identity/raw evidence/digest", ErrInvalid, i)
		}
	}
	if !subset {
		if _, err := s.ReplaceIntelligenceItemsStream(ctx, orgID, sourceID, &sliceIntelligenceItemIterator{items: items}); err != nil {
			return 0, err
		}
		if err := s.MarkIntelligenceSourceSucceeded(ctx, sourceID, len(items), rawSHA, revision); err != nil {
			return 0, err
		}
		return len(items), nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('parcelot:intel:' || $1::text)::bigint)`, orgID); err != nil {
		return 0, fmt.Errorf("lock org intelligence state: %w", err)
	}
	for _, item := range items {
		aliases := item.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		cwes := item.CWEs
		if cwes == nil {
			cwes = []string{}
		}
		refs := item.ReferenceURLs
		if refs == nil {
			refs = []string{}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO intelligence_items (org_id, source_id, external_id, aliases, cwes, epss_score, epss_percentile,
				kev_exploited, vendor_project, product, vulnerability_name, required_action, notes, evidence_url,
				reference_urls, date_added, due_date, raw, raw_sha256, upstream_modified_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
			ON CONFLICT (source_id, external_id) DO UPDATE SET
				aliases=EXCLUDED.aliases, cwes=EXCLUDED.cwes, epss_score=EXCLUDED.epss_score,
				epss_percentile=EXCLUDED.epss_percentile, kev_exploited=EXCLUDED.kev_exploited,
				vendor_project=EXCLUDED.vendor_project, product=EXCLUDED.product,
				vulnerability_name=EXCLUDED.vulnerability_name, required_action=EXCLUDED.required_action,
				notes=EXCLUDED.notes, evidence_url=EXCLUDED.evidence_url, reference_urls=EXCLUDED.reference_urls,
				date_added=EXCLUDED.date_added, due_date=EXCLUDED.due_date, raw=EXCLUDED.raw,
				raw_sha256=EXCLUDED.raw_sha256, upstream_modified_at=EXCLUDED.upstream_modified_at, updated_at=now()`,
			orgID, sourceID, item.ExternalID, aliases, cwes, item.EPSSScore, item.EPSSPercentile,
			item.KEVExploited, item.VendorProject, item.Product, item.VulnerabilityName, item.RequiredAction,
			item.Notes, item.EvidenceURL, refs, item.DateAdded, item.DueDate, string(item.Raw), item.RawSHA256,
			item.UpstreamModifiedAt); err != nil {
			return 0, err
		}
	}
	var total int
	if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM intelligence_items WHERE source_id=$1`, sourceID).Scan(&total); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE intelligence_sources SET status='succeeded', item_count=$2, raw_sha256=$3, upstream_revision=$4,
			last_error='', last_finished_at=now(), updated_at=now() WHERE id=$1`,
		sourceID, total, rawSHA, revision); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(items), nil
}

// stampMaliciousFindingProvenanceTx attaches explicit malicious-feed source
// provenance to scan findings matched by malicious-package intelligence
// entries and removes stale provenance when a match no longer exists.
func stampMaliciousFindingProvenanceTx(ctx context.Context, tx pgx.Tx, orgID uuid.UUID) error {
	if _, err := tx.Exec(ctx, `
		WITH feeds AS (
			SELECT m.scan_finding_id,
				jsonb_agg(jsonb_build_object(
					'source_key', src.key,
					'source_name', src.name,
					'license', src.license,
					'attribution', src.attribution,
					'redistribution_class', src.redistribution_class,
					'transformer', src.transformer,
					'normalization_version', src.normalization_version,
					'upstream_revision', src.upstream_revision,
					'external_id', i.external_id,
					'evidence_url', i.evidence_url,
					'raw_sha256', i.raw_sha256,
					'match_type', m.match_type,
					'confidence', m.confidence
				) ORDER BY src.key, i.external_id) AS sources
			FROM intelligence_matches m
			JOIN intelligence_items i ON i.id = m.intelligence_item_id
			JOIN intelligence_sources src ON src.id = i.source_id
			WHERE m.org_id = $1 AND (
				src.key = 'openssf-malicious' OR
				UPPER(i.external_id) LIKE 'MAL-%' OR
				EXISTS (SELECT 1 FROM unnest(i.aliases) a WHERE UPPER(a) LIKE 'MAL-%')
			)
			GROUP BY m.scan_finding_id
		)
		UPDATE scan_findings f
		SET source_provenance = jsonb_set(COALESCE(f.source_provenance, '{}'::jsonb), '{malicious_feed}', feeds.sources, true)
		FROM feeds
		WHERE f.id = feeds.scan_finding_id AND f.org_id = $1`, orgID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		UPDATE scan_findings f
		SET source_provenance = f.source_provenance - 'malicious_feed'
		WHERE f.org_id = $1 AND f.source_provenance ? 'malicious_feed'
			AND NOT EXISTS (
				SELECT 1 FROM intelligence_matches m
				JOIN intelligence_items i ON i.id = m.intelligence_item_id
				JOIN intelligence_sources src ON src.id = i.source_id
				WHERE m.org_id = $1 AND m.scan_finding_id = f.id AND (
					src.key = 'openssf-malicious' OR
					UPPER(i.external_id) LIKE 'MAL-%' OR
					EXISTS (SELECT 1 FROM unnest(i.aliases) a WHERE UPPER(a) LIKE 'MAL-%')
				)
			)`, orgID)
	return err
}
