package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// WatchtowerProjectRef is one repository/project affected by a timeline entry.
type WatchtowerProjectRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// WatchtowerTimelineEntry is one relevant change in the tenant brief.
type WatchtowerTimelineEntry struct {
	ID          string                 `json:"id"`
	Kind        string                 `json:"kind"`
	OccurredAt  time.Time              `json:"occurred_at"`
	Title       string                 `json:"title"`
	Summary     string                 `json:"summary"`
	SourceKey   string                 `json:"source_key"`
	ExternalID  string                 `json:"external_id,omitempty"`
	Identifiers []string               `json:"identifiers"`
	Projects    []WatchtowerProjectRef `json:"projects"`
	Confidence  string                 `json:"confidence"`
	MatchBasis  string                 `json:"match_basis"`
	EventType   string                 `json:"event_type,omitempty"`
	EvidenceURL string                 `json:"evidence_url,omitempty"`
	Payload     json.RawMessage        `json:"payload,omitempty"`
}

// WatchtowerDigest is one daily grouped summary of the timeline.
type WatchtowerDigest struct {
	Date     string         `json:"date"`
	Headline string         `json:"headline"`
	Summary  string         `json:"summary"`
	Counts   map[string]int `json:"counts"`
}

// WatchtowerSummary counts the brief contents for the chosen window.
type WatchtowerSummary struct {
	RelevantChanges  int `json:"relevant_changes"`
	AdvisoryChanges  int `json:"advisory_changes"`
	KEVChanges       int `json:"kev_changes"`
	EPSSChanges      int `json:"epss_changes"`
	MatchedNews      int `json:"matched_news"`
	UnverifiedNews   int `json:"unverified_news"`
	AffectedProjects int `json:"affected_projects"`
}

// WatchtowerBrief is the per-tenant threat watch document.
type WatchtowerBrief struct {
	GeneratedAt time.Time                 `json:"generated_at"`
	WindowStart time.Time                 `json:"window_start"`
	WindowEnd   time.Time                 `json:"window_end"`
	WindowDays  int                       `json:"window_days"`
	Summary     WatchtowerSummary         `json:"summary"`
	Digests     []WatchtowerDigest        `json:"digests"`
	Timeline    []WatchtowerTimelineEntry `json:"timeline"`
}

type watchtowerTracked struct {
	Identifier string
	Projects   map[uuid.UUID]string
}

type watchtowerTrackedSet map[string]*watchtowerTracked

func (s watchtowerTrackedSet) add(identifier string, projectID uuid.UUID, projectName string) {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return
	}
	entry := s[identifier]
	if entry == nil {
		entry = &watchtowerTracked{Identifier: identifier, Projects: map[uuid.UUID]string{}}
		s[identifier] = entry
	}
	entry.Projects[projectID] = projectName
}

func (s watchtowerTrackedSet) projectRefs(identifier string) []WatchtowerProjectRef {
	entry := s[identifier]
	if entry == nil {
		return []WatchtowerProjectRef{}
	}
	refs := make([]WatchtowerProjectRef, 0, len(entry.Projects))
	for id, name := range entry.Projects {
		refs = append(refs, WatchtowerProjectRef{ID: id, Name: name})
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Name != refs[j].Name {
			return refs[i].Name < refs[j].Name
		}
		return refs[i].ID.String() < refs[j].ID.String()
	})
	return refs
}

func (s watchtowerTrackedSet) mergeProjects(identifier string) []WatchtowerProjectRef {
	return s.projectRefs(identifier)
}

func watchtowerKindForEvent(eventType string) (kind, titlePrefix, confidence string) {
	switch eventType {
	case "advisory.added":
		return "advisory_delta", "New advisory", "confirmed"
	case "advisory.changed":
		return "advisory_delta", "Advisory updated", "confirmed"
	case "advisory.removed":
		return "advisory_delta", "Advisory withdrawn", "confirmed"
	case "kev.changed":
		return "kev_move", "KEV exploitation change", "confirmed"
	case "epss.changed":
		return "epss_move", "EPSS score change", "high"
	default:
		return "advisory_delta", "Intelligence change", "confirmed"
	}
}

// WatchtowerBrief builds the per-tenant relevant-change brief from persisted
// delta events, matched news and unverified news in the chosen window.
func (s *Store) WatchtowerBrief(ctx context.Context, orgID uuid.UUID, projectID *uuid.UUID, days int) (WatchtowerBrief, error) {
	if days <= 0 {
		days = 30
	}
	if days > 90 {
		days = 90
	}
	now := time.Now().UTC()
	windowStart := now.Add(-time.Duration(days) * 24 * time.Hour)
	brief := WatchtowerBrief{
		GeneratedAt: now, WindowStart: windowStart, WindowEnd: now, WindowDays: days,
		Digests: []WatchtowerDigest{}, Timeline: []WatchtowerTimelineEntry{},
	}

	// Build tracked identifiers from each project's latest default-branch scan.
	latestArgs := []any{orgID}
	latestWhere := "e.org_id=$1 AND e.scan_type='dependency-vulnerabilities' AND e.on_default_branch"
	latestWhere, latestArgs = appendProjectVisibilityFilter(ctx, "$1", "e.project_id", latestWhere, latestArgs)
	projFilter := " AND p.status = 'active' AND NOT p.hidden"
	if projectID != nil {
		latestArgs = append(latestArgs, *projectID)
		latestWhere += fmt.Sprintf(" AND e.project_id=$%d", len(latestArgs))
		projFilter = ""
	}
	tracked := watchtowerTrackedSet{}
	rows, err := s.pool.Query(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (e.project_id) e.project_id, e.scan_run_id
			FROM scan_evidence e
			WHERE `+latestWhere+`
			ORDER BY e.project_id, e.finished_at DESC, e.created_at DESC
		)
		SELECT DISTINCT l.project_id, p.repo_full_name, ident
		FROM latest l
		JOIN projects p ON p.id = l.project_id`+projFilter+`
		JOIN scan_findings f ON f.scan_run_id = l.scan_run_id AND f.org_id=$1
		CROSS JOIN LATERAL (
			SELECT f.vulnerability_id AS ident
			UNION
			SELECT unnest(f.aliases) AS ident
		) ids
		WHERE ident <> ''`, latestArgs...)
	if err != nil {
		return brief, fmt.Errorf("watchtower tracked query: %w", err)
	}
	for rows.Next() {
		var project uuid.UUID
		var projectName, identifier string
		if err := rows.Scan(&project, &projectName, &identifier); err != nil {
			rows.Close()
			return brief, err
		}
		tracked.add(identifier, project, projectName)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return brief, err
	}
	rows.Close()

	// Relevant advisory/KEV/EPSS delta events whose external id is tracked.
	deltaArgs := []any{orgID, windowStart}
	deltaWhere := `ev.org_id=$1 AND ev.occurred_at >= $2
		AND ev.event_type IN ('advisory.added','advisory.changed','advisory.removed','kev.changed','epss.changed')`
	rows, err = s.pool.Query(ctx, `
		SELECT ev.id, ev.event_type, ev.occurred_at, ev.source_key, ev.external_id, ev.payload,
			COALESCE(i.vulnerability_name, ''), COALESCE(i.notes, ''), COALESCE(i.evidence_url, '')
		FROM intelligence_delta_events ev
		LEFT JOIN intelligence_items i ON i.org_id=ev.org_id AND i.source_id=ev.source_id AND i.external_id=ev.external_id
		WHERE `+deltaWhere+`
		ORDER BY ev.occurred_at DESC, ev.id DESC LIMIT 200`, deltaArgs...)
	if err != nil {
		return brief, err
	}
	for rows.Next() {
		var id uuid.UUID
		var eventType, sourceKey, externalID string
		var rawPayload []byte
		var occurred time.Time
		var vulnName, notes, evidenceURL string
		if err := rows.Scan(&id, &eventType, &occurred, &sourceKey, &externalID, &rawPayload, &vulnName, &notes, &evidenceURL); err != nil {
			rows.Close()
			return brief, err
		}
		// Only include changes whose external id is explicitly tracked by at least one visible project.
		refs := tracked.mergeProjects(externalID)
		if projectID != nil {
			filtered := refs[:0]
			for _, ref := range refs {
				if ref.ID == *projectID {
					filtered = append(filtered, ref)
				}
			}
			refs = filtered
		}
		if len(refs) == 0 {
			continue
		}
		kind, prefix, confidence := watchtowerKindForEvent(eventType)
		title := strings.TrimSpace(vulnName)
		if title == "" {
			title = externalID
		}
		entry := WatchtowerTimelineEntry{
			ID: id.String(), Kind: kind, OccurredAt: occurred,
			Title:     fmt.Sprintf("%s: %s", prefix, title),
			Summary:   fmt.Sprintf("%s matched project evidence via explicit identifier %s", prefix, externalID),
			SourceKey: sourceKey, ExternalID: externalID,
			Identifiers: []string{externalID}, Projects: refs,
			Confidence: confidence, MatchBasis: "exact_identifier", EventType: eventType,
			EvidenceURL: evidenceURL, Payload: rawPayload,
		}
		if len(notes) > 0 {
			entry.Summary = truncateWatchtowerText(notes, 600)
		}
		brief.Timeline = append(brief.Timeline, entry)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return brief, err
	}
	rows.Close()

	// Matched news: explicit identifier in the headline/summary must equal a tracked finding id/alias.
	rows, err = s.pool.Query(ctx, `
		SELECT i.id, COALESCE(i.upstream_modified_at, i.date_added::timestamptz, i.created_at),
			i.external_id, i.vulnerability_name, i.notes, i.evidence_url, src.key, i.aliases
		FROM intelligence_items i
		JOIN intelligence_sources src ON src.id=i.source_id AND src.org_id=i.org_id
		WHERE i.org_id=$1
			AND (src.transformer='parcelot-intel-news' OR src.key LIKE 'news-%')
			AND COALESCE(i.upstream_modified_at, i.date_added::timestamptz, i.created_at) >= $2
		ORDER BY COALESCE(i.upstream_modified_at, i.date_added::timestamptz, i.created_at) DESC LIMIT 200`, orgID, windowStart)
	if err != nil {
		return brief, err
	}
	type newsRow struct {
		id          uuid.UUID
		occurred    time.Time
		externalID  string
		title       string
		notes       string
		evidenceURL string
		sourceKey   string
		aliases     []string
	}
	newsRows := []newsRow{}
	for rows.Next() {
		var row newsRow
		if err := rows.Scan(&row.id, &row.occurred, &row.externalID, &row.title, &row.notes, &row.evidenceURL, &row.sourceKey, &row.aliases); err != nil {
			rows.Close()
			return brief, err
		}
		newsRows = append(newsRows, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return brief, err
	}
	rows.Close()
	for _, row := range newsRows {
		matchedIdentifiers := []string{}
		projects := map[uuid.UUID]string{}
		for _, alias := range row.aliases {
			entry := tracked[strings.TrimSpace(alias)]
			if entry == nil {
				continue
			}
			matchedIdentifiers = append(matchedIdentifiers, alias)
			for id, name := range entry.Projects {
				if projectID != nil && id != *projectID {
					continue
				}
				projects[id] = name
			}
		}
		if len(matchedIdentifiers) == 0 || len(projects) == 0 {
			continue
		}
		refs := make([]WatchtowerProjectRef, 0, len(projects))
		for id, name := range projects {
			refs = append(refs, WatchtowerProjectRef{ID: id, Name: name})
		}
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].Name != refs[j].Name {
				return refs[i].Name < refs[j].Name
			}
			return refs[i].ID.String() < refs[j].ID.String()
		})
		sort.Strings(matchedIdentifiers)
		summary := "News headline/summary contains explicit identifier " + strings.Join(matchedIdentifiers, ", ") + " matched to " + refs[0].Name
		if len(row.notes) > 0 {
			summary = truncateWatchtowerText(row.notes, 500)
		}
		brief.Timeline = append(brief.Timeline, WatchtowerTimelineEntry{
			ID: row.id.String(), Kind: "matched_news", OccurredAt: row.occurred,
			Title: row.title, Summary: summary, SourceKey: row.sourceKey, ExternalID: row.externalID,
			Identifiers: matchedIdentifiers, Projects: refs,
			Confidence: "medium", MatchBasis: "headline_identifier", EvidenceURL: row.evidenceURL,
		})
	}

	// Unlinked/unverified news items without any explicit identifier: shown only as unverified, never matched.
	rows, err = s.pool.Query(ctx, `
		SELECT i.id, COALESCE(i.upstream_modified_at, i.date_added::timestamptz, i.created_at),
			i.external_id, i.vulnerability_name, i.notes, i.evidence_url, src.key
		FROM intelligence_items i
		JOIN intelligence_sources src ON src.id=i.source_id AND src.org_id=i.org_id
		WHERE i.org_id=$1
			AND (src.transformer='parcelot-intel-news' OR src.key LIKE 'news-%')
			AND COALESCE(i.upstream_modified_at, i.date_added::timestamptz, i.created_at) >= $2
			AND cardinality(i.aliases) = 0
		ORDER BY COALESCE(i.upstream_modified_at, i.date_added::timestamptz, i.created_at) DESC LIMIT 20`, orgID, windowStart)
	if err != nil {
		return brief, err
	}
	for rows.Next() {
		var id uuid.UUID
		var occurred time.Time
		var externalID, title, notes, evidenceURL, sourceKey string
		if err := rows.Scan(&id, &occurred, &externalID, &title, &notes, &evidenceURL, &sourceKey); err != nil {
			rows.Close()
			return brief, err
		}
		summary := truncateWatchtowerText(notes, 500)
		if summary == "" {
			summary = "No explicit CVE/GHSA identifier in this news item; shown unverified and never auto-linked to findings."
		}
		brief.Timeline = append(brief.Timeline, WatchtowerTimelineEntry{
			ID: id.String(), Kind: "unverified_news", OccurredAt: occurred,
			Title: title, Summary: summary, SourceKey: sourceKey, ExternalID: externalID,
			Identifiers: []string{}, Projects: []WatchtowerProjectRef{},
			Confidence: "unverified", MatchBasis: "unlinked", EvidenceURL: evidenceURL,
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return brief, err
	}
	rows.Close()

	sort.SliceStable(brief.Timeline, func(i, j int) bool {
		if !brief.Timeline[i].OccurredAt.Equal(brief.Timeline[j].OccurredAt) {
			return brief.Timeline[i].OccurredAt.After(brief.Timeline[j].OccurredAt)
		}
		return brief.Timeline[i].ID > brief.Timeline[j].ID
	})
	projectSet := map[uuid.UUID]bool{}
	digestMap := map[string]*WatchtowerDigest{}
	for _, entry := range brief.Timeline {
		switch entry.Kind {
		case "advisory_delta":
			brief.Summary.AdvisoryChanges++
		case "kev_move":
			brief.Summary.KEVChanges++
		case "epss_move":
			brief.Summary.EPSSChanges++
		case "matched_news":
			brief.Summary.MatchedNews++
		case "unverified_news":
			brief.Summary.UnverifiedNews++
		}
		for _, project := range entry.Projects {
			projectSet[project.ID] = true
		}
		date := entry.OccurredAt.UTC().Format("2006-01-02")
		digest := digestMap[date]
		if digest == nil {
			digest = &WatchtowerDigest{Date: date, Counts: map[string]int{}}
			digestMap[date] = digest
		}
		digest.Counts[entry.Kind]++
	}
	brief.Summary.AffectedProjects = len(projectSet)
	brief.Summary.RelevantChanges = brief.Summary.AdvisoryChanges + brief.Summary.KEVChanges +
		brief.Summary.EPSSChanges + brief.Summary.MatchedNews
	dates := make([]string, 0, len(digestMap))
	for date := range digestMap {
		dates = append(dates, date)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dates)))
	for _, date := range dates {
		digest := digestMap[date]
		total := 0
		parts := []string{}
		for kind, count := range digest.Counts {
			if count > 0 {
				total += count
				parts = append(parts, fmt.Sprintf("%d %s", count, strings.ReplaceAll(kind, "_", " ")))
			}
		}
		sort.Strings(parts)
		digest.Headline = fmt.Sprintf("%d %s on %s", total, map[bool]string{true: "change", false: "changes"}[total == 1], date)
		digest.Summary = strings.Join(parts, ", ")
		brief.Digests = append(brief.Digests, *digest)
	}
	return brief, nil
}

func truncateWatchtowerText(value string, max int) string {
	clean := strings.Join(strings.Fields(strings.ToValidUTF8(value, "")), " ")
	if max <= 0 || len(clean) <= max {
		return clean
	}
	end := max
	for end > 0 && !strings.HasPrefix(clean[end:], " ") && end > 0 {
		end--
	}
	return strings.TrimSpace(clean[:end]) + "…"
}
