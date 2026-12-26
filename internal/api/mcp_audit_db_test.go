//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestMCPHTTPSessionAuditDoesNotDuplicateOrLogReadsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	srv := newAPIDBTestServer(t, st)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	t.Cleanup(func() {
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM audit_events WHERE org_id=$1`, owner.OrgID)
		_, _ = st.Pool().Exec(context.Background(), `DELETE FROM board_plans WHERE org_id=$1`, owner.OrgID)
	})
	mint := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name":   "mcp-audit-dbtest",
		"scopes": []string{"read", "write"},
		"days":   1,
	}, nil, cookie)
	if mint.Code != http.StatusCreated {
		t.Fatalf("mint token = %d: %s", mint.Code, mint.Body.String())
	}
	var minted struct {
		Token  string `json:"token"`
		Record struct {
			ID uuid.UUID `json:"id"`
		} `json:"record"`
	}
	if err := json.Unmarshal(mint.Body.Bytes(), &minted); err != nil {
		t.Fatalf("decode minted token: %v", err)
	}
	countWrites := func() int {
		var count int
		if err := st.Pool().QueryRow(ctx, `
			SELECT count(*) FROM audit_events WHERE org_id=$1 AND action='api.write'
		`, owner.OrgID).Scan(&count); err != nil {
			t.Fatalf("count api.write audit events: %v", err)
		}
		return count
	}
	call := func(session string, frame map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		headers := map[string]string{"Authorization": "Bearer " + minted.Token}
		if session != "" {
			headers["Mcp-Session-Id"] = session
		}
		return doJSONRequest(srv, http.MethodPost, "/api/v1/mcp", frame, headers)
	}
	init := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "audit-test", "version": "1.0"},
		},
	}
	rec := call("", init)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", rec.Code, rec.Body.String())
	}
	session := rec.Header().Get(mcpSessionHeader)
	if session == "" {
		t.Fatal("initialize response missing session header")
	}
	if countWrites() != 0 {
		t.Fatal("initialize emitted api.write audit event")
	}
	rec = call(session, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("initialized notification status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = call(session, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "parcelot_config_actions") {
		t.Fatalf("tools/list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if countWrites() != 0 {
		t.Fatal("read-only tools/list emitted api.write audit event")
	}
	preview := map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "parcelot_config_actions",
			"arguments": map[string]any{
				"action": "set_board_plan",
				"items":  []any{},
			},
		},
	}
	rec = call(session, preview)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"requires_confirmation":true`) {
		t.Fatalf("write preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	if countWrites() != 0 {
		t.Fatal("write preview emitted api.write audit event")
	}
	confirmed := map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name": "parcelot_config_actions",
			"arguments": map[string]any{
				"action":  "set_board_plan",
				"items":   []any{},
				"confirm": true,
			},
		},
	}
	rec = call(session, confirmed)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("confirmed write status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := countWrites(); got != 1 {
		t.Fatalf("confirmed write api.write audit rows = %d, want exactly 1", got)
	}
	var matching int
	if err := st.Pool().QueryRow(ctx, `
		SELECT count(*) FROM audit_events
		WHERE org_id=$1 AND action='api.write'
		  AND subject='PUT /api/v1/board/plan'
		  AND metadata->'auth_token'->>'token_id'=$2
	`, owner.OrgID, minted.Record.ID.String()).Scan(&matching); err != nil {
		t.Fatalf("query confirmed write audit event: %v", err)
	}
	if matching != 1 {
		t.Fatalf("inner PUT /api/v1/board/plan audit rows with token identity = %d, want 1", matching)
	}
}
