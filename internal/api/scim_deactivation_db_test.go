//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
)

func TestSCIMDeactivationRevokesSessionsTokensAndPasswordLogin(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	ownerPass := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, ownerPass)
	cfg := &config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}
	srv := New(cfg, st, nil, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, ownerPass)

	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "deprovision"}, nil, ownerCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create scim token = %d: %s", rec.Code, rec.Body.String())
	}
	var scimTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &scimTok)
	authHdr := map[string]string{"Authorization": "Bearer " + scimTok.Token}

	email := "scim-member-" + strings.ToLower(owner.ID.String()[:6]) + "@example.invalid"
	const memberPass = "member-pass-123456"
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/scim/v2/Users", map[string]any{
		"userName": email, "displayName": "SCIM Member", "active": true, "password": memberPass,
	}, authHdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create scim user = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// Separate HTTP client session for the member.
	memberLogin := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/login", map[string]string{"email": email, "password": memberPass}, nil)
	if memberLogin.Code != http.StatusOK {
		t.Fatalf("member login = %d: %s", memberLogin.Code, memberLogin.Body.String())
	}
	var memberCookie *http.Cookie
	for _, c := range memberLogin.Result().Cookies() {
		if c.Name == "parcelot_session" {
			memberCookie = c
		}
	}
	if memberCookie == nil {
		t.Fatal("missing member session cookie")
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/auth/tokens", map[string]any{
		"name": "member-token", "scopes": []string{"read"},
	}, nil, memberCookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("member token create = %d: %s", rec.Code, rec.Body.String())
	}
	var tokenBody struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokenBody)
	tokenHdr := map[string]string{"Authorization": "Bearer " + tokenBody.Token}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/auth/me", nil, tokenHdr); rec.Code != http.StatusOK {
		t.Fatalf("member token work before deactivate = %d", rec.Code)
	}

	// SCIM PATCH active=false deprovisions the user in place.
	rec = doJSONRequest(srv, http.MethodPatch, "/api/v1/scim/v2/Users/"+created.ID, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	}, authHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("deactivate scim user = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/auth/me", nil, nil, memberCookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session survived deprovisioning: %d", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/auth/me", nil, tokenHdr); rec.Code != http.StatusUnauthorized {
		t.Fatalf("API token survived deprovisioning: %d", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/login", map[string]string{"email": email, "password": memberPass}, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("deactivated password login = %d, want 401", rec.Code)
	}
}
