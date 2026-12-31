package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AuditEvent is one tenant-scoped audit record joined with its actor.
type AuditEvent struct {
	ID         uuid.UUID       `json:"id"`
	OrgID      *uuid.UUID      `json:"org_id"`
	UserID     *uuid.UUID      `json:"user_id"`
	ActorEmail string          `json:"actor_email"`
	ActorName  string          `json:"actor_name"`
	Action     string          `json:"action"`
	Subject    string          `json:"subject"`
	Metadata   json.RawMessage `json:"metadata"`
	CreatedAt  time.Time       `json:"created_at"`
}

// AuditFilter configures AuditEvents queries.
type AuditFilter struct {
	Action           string
	UserID           *uuid.UUID
	Subject          string
	Query            string
	MetadataDecision string
	Since            *time.Time
	Until            *time.Time
	Limit            int
	Offset           int
}

// auditScope accumulates parameterized predicates for audit_events queries.
type auditScope struct {
	orgID      uuid.UUID
	args       []any
	predicates []string
}

func newAuditScope(orgID uuid.UUID) *auditScope {
	return &auditScope{orgID: orgID, args: []any{orgID}, predicates: []string{"a.org_id=$1"}}
}

func (sc *auditScope) equal(column string, value any) {
	sc.args = append(sc.args, value)
	sc.predicates = append(sc.predicates, fmt.Sprintf("%s=$%d", column, len(sc.args)))
}

func (sc *auditScope) since(column string, value time.Time) {
	sc.args = append(sc.args, value)
	sc.predicates = append(sc.predicates, fmt.Sprintf("%s >= $%d", column, len(sc.args)))
}

func (sc *auditScope) until(column string, value time.Time) {
	sc.args = append(sc.args, value)
	sc.predicates = append(sc.predicates, fmt.Sprintf("%s <= $%d", column, len(sc.args)))
}

func (sc *auditScope) metadataDecision(value string) {
	sc.args = append(sc.args, strings.ToLower(strings.TrimSpace(value)))
	sc.predicates = append(sc.predicates, fmt.Sprintf("a.metadata->>'decision'=$%d", len(sc.args)))
}

func (sc *auditScope) textSearch(term string) {
	sc.args = append(sc.args, "%"+strings.ToLower(term)+"%")
	placeholder := fmt.Sprintf("$%d", len(sc.args))
	sc.predicates = append(sc.predicates, "(lower(a.action) LIKE "+placeholder+
		" OR lower(a.subject) LIKE "+placeholder+
		" OR lower(coalesce(u.email,'')) LIKE "+placeholder+
		" OR lower(coalesce(u.name,'')) LIKE "+placeholder+")")
}

func (sc *auditScope) where() string {
	return strings.Join(sc.predicates, " AND ")
}

// buildAuditFilterScope translates an AuditFilter into parameterized SQL
// predicates and normalized paging bounds.
func buildAuditFilterScope(orgID uuid.UUID, filter AuditFilter) (*auditScope, int, int) {
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	scope := newAuditScope(orgID)
	if action := strings.TrimSpace(filter.Action); action != "" {
		scope.equal("a.action", action)
	}
	if filter.UserID != nil {
		scope.equal("a.user_id", *filter.UserID)
	}
	if subject := strings.TrimSpace(filter.Subject); subject != "" {
		scope.equal("a.subject", subject)
	}
	if query := strings.TrimSpace(filter.Query); query != "" {
		scope.textSearch(query)
	}
	if decision := strings.ToLower(strings.TrimSpace(filter.MetadataDecision)); decision != "" {
		scope.metadataDecision(decision)
	}
	if filter.Since != nil {
		scope.since("a.created_at", filter.Since.UTC())
	}
	if filter.Until != nil {
		scope.until("a.created_at", filter.Until.UTC())
	}
	return scope, limit, offset
}

// AuditEvents returns a bounded page of audit events for an org.
func (s *Store) AuditEvents(ctx context.Context, orgID uuid.UUID, filter AuditFilter) ([]AuditEvent, int, error) {
	scope, limit, offset := buildAuditFilterScope(orgID, filter)
	where := scope.where()

	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		FROM audit_events a
		LEFT JOIN users u ON u.id=a.user_id
		WHERE `+where, scope.args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	pageArgs := append(append([]any{}, scope.args...), limit, offset)
	limitPlaceholder := fmt.Sprintf("$%d", len(scope.args)+1)
	offsetPlaceholder := fmt.Sprintf("$%d", len(scope.args)+2)
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.org_id, a.user_id, COALESCE(u.email,''), COALESCE(u.name,''),
			a.action, a.subject, a.metadata, a.created_at
		FROM audit_events a
		LEFT JOIN users u ON u.id=a.user_id
		WHERE `+where+`
		ORDER BY a.created_at DESC, a.id DESC
		LIMIT `+limitPlaceholder+` OFFSET `+offsetPlaceholder, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	events := []AuditEvent{}
	for rows.Next() {
		var event AuditEvent
		if err := rows.Scan(
			&event.ID,
			&event.OrgID,
			&event.UserID,
			&event.ActorEmail,
			&event.ActorName,
			&event.Action,
			&event.Subject,
			&event.Metadata,
			&event.CreatedAt,
		); err != nil {
			return nil, 0, err
		}
		if len(event.Metadata) == 0 {
			event.Metadata = json.RawMessage(`{}`)
		}
		events = append(events, event)
	}
	return events, total, rows.Err()
}

// Audit records one tenant-scoped audit event. Callers intentionally discard
// the write error at the edge so audit persistence never fails the primary
// operation.
func (s *Store) Audit(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, action, subject string) {
	s.AuditWithMeta(ctx, orgID, userID, action, subject, nil)
}

// AuditActor identifies the API token behind an authenticated agent write.
type AuditActor struct {
	TokenID     string   `json:"token_id"`
	TokenName   string   `json:"token_name"`
	TokenPrefix string   `json:"token_prefix"`
	Scopes      []string `json:"scopes,omitempty"`
	AuthKind    string   `json:"auth_kind"`
}

type auditActorKey struct{}

// WithAuditActor attaches token identity to a request context.
func WithAuditActor(ctx context.Context, actor AuditActor) context.Context {
	return context.WithValue(ctx, auditActorKey{}, actor)
}

// AuditActorFromContext returns the token identity attached by API middleware.
func AuditActorFromContext(ctx context.Context) (AuditActor, bool) {
	actor, ok := ctx.Value(auditActorKey{}).(AuditActor)
	return actor, ok
}

// AuditWithMeta records one tenant-scoped audit event with JSON metadata and
// automatically attaches API token identity when present on the context.
func (s *Store) AuditWithMeta(ctx context.Context, orgID uuid.UUID, userID *uuid.UUID, action, subject string, meta map[string]any) {
	if meta == nil {
		meta = map[string]any{}
	}
	if actor, ok := AuditActorFromContext(ctx); ok {
		if _, exists := meta["auth_token"]; !exists {
			meta["auth_token"] = actor
		}
	}
	metadata, _ := json.Marshal(meta)
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_events (org_id, user_id, action, subject, metadata)
		VALUES ($1,$2,$3,$4,$5)`, orgID, userID, action, subject, string(metadata))
}
