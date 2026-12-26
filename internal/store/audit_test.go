package store

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBuildAuditFilterScopeBoundsAndPredicates(t *testing.T) {
	orgID := uuid.New()
	userID := uuid.New()
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("offset", 3600))
	until := time.Date(2026, 1, 3, 3, 4, 5, 0, time.UTC)

	scope, limit, offset := buildAuditFilterScope(orgID, AuditFilter{
		Action:  " auth.login ",
		UserID:  &userID,
		Subject: " person@example.invalid ",
		Query:   "Example",
		Since:   &since,
		Until:   &until,
		Limit:   1000,
		Offset:  -5,
	})
	if limit != 100 || offset != 0 {
		t.Fatalf("bounds = (%d, %d), want (100, 0)", limit, offset)
	}
	if len(scope.args) != 7 {
		t.Fatalf("args = %d, want 7: %#v", len(scope.args), scope.args)
	}
	if scope.args[0] != orgID || scope.args[1] != "auth.login" || scope.args[2] != userID || scope.args[3] != "person@example.invalid" {
		t.Fatalf("unexpected leading args: %#v", scope.args)
	}
	if scope.args[4] != "%example%" {
		t.Fatalf("query arg = %#v, want %%example%%", scope.args[4])
	}
	if got, ok := scope.args[5].(time.Time); !ok || !got.Equal(since.UTC()) || got.Location() != time.UTC {
		t.Fatalf("since arg = %#v, want UTC %s", scope.args[5], since.UTC())
	}
	if got, ok := scope.args[6].(time.Time); !ok || !got.Equal(until) {
		t.Fatalf("until arg = %#v, want %s", scope.args[6], until)
	}
	where := scope.where()
	if where == "" || where == "a.org_id=$1" {
		t.Fatalf("filters produced empty predicate set: %q", where)
	}
	for _, fragment := range []string{"a.org_id=$1", "a.action=$2", "a.user_id=$3", "a.subject=$4", "a.created_at >= $6", "a.created_at <= $7", "lower(a.action) LIKE $5"} {
		if !strings.Contains(where, fragment) {
			t.Fatalf("where %q missing %q", where, fragment)
		}
	}
}

func TestBuildAuditFilterScopeDefaults(t *testing.T) {
	scope, limit, offset := buildAuditFilterScope(uuid.New(), AuditFilter{})
	if limit != 100 || offset != 0 || len(scope.args) != 1 {
		t.Fatalf("unexpected defaults: limit=%d offset=%d args=%d", limit, offset, len(scope.args))
	}
	if scope.where() != "a.org_id=$1" {
		t.Fatalf("default where = %q", scope.where())
	}
	_, limit, offset = buildAuditFilterScope(uuid.New(), AuditFilter{Limit: 250, Offset: 40})
	if limit != 250 || offset != 40 {
		t.Fatalf("valid paging changed: limit=%d offset=%d", limit, offset)
	}
}
