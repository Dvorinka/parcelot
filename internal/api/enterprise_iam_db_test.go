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
	"github.com/dvorinka/parcelot/internal/secrets"
)

func TestEnterpriseIAMLegalHoldRetentionEvidencePackAndSecurityTxtDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-iam-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080", RetentionDays: 365}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	// RFC 9116 security.txt public route.
	secRec := doJSONRequest(srv, http.MethodGet, "/.well-known/security.txt", nil, nil)
	if secRec.Code != http.StatusOK || !strings.Contains(secRec.Body.String(), "Contact:") {
		t.Fatalf("GET /.well-known/security.txt = %d: %s", secRec.Code, secRec.Body.String())
	}

	// Custom RBAC role rejects unknown permission and persists valid role.
	badRole := doJSONRequest(srv, http.MethodPost, "/api/v1/iam/roles", map[string]any{
		"name": "bad", "permissions": []string{"superadmin:all"},
	}, nil, cookie)
	if badRole.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid permission, got %d: %s", badRole.Code, badRole.Body.String())
	}
	goodRole := doJSONRequest(srv, http.MethodPost, "/api/v1/iam/roles", map[string]any{
		"name": "auditor-readonly", "description": "Read-only compliance", "permissions": []string{"projects:read", "audit:read", "compliance:export"},
	}, nil, cookie)
	if goodRole.Code != http.StatusOK {
		t.Fatalf("POST /iam/roles = %d: %s", goodRole.Code, goodRole.Body.String())
	}
	var roleBody struct {
		Role struct {
			ID string `json:"id"`
		} `json:"role"`
	}
	_ = json.Unmarshal(goodRole.Body.Bytes(), &roleBody)
	delRole := doJSONRequest(srv, http.MethodDelete, "/api/v1/iam/roles/"+roleBody.Role.ID, nil, nil, cookie)
	if delRole.Code != http.StatusOK {
		t.Fatalf("DELETE /iam/roles = %d: %s", delRole.Code, delRole.Body.String())
	}

	// Legal hold blocks retention pruning.
	holdRec := doJSONRequest(srv, http.MethodPost, "/api/v1/retention/legal-holds", map[string]any{
		"name": "incident-hold", "reason": "investigation", "scope": "all",
	}, nil, cookie)
	if holdRec.Code != http.StatusCreated {
		t.Fatalf("POST /retention/legal-holds = %d: %s", holdRec.Code, holdRec.Body.String())
	}
	var holdBody struct {
		LegalHold struct {
			ID string `json:"id"`
		} `json:"legal_hold"`
	}
	_ = json.Unmarshal(holdRec.Body.Bytes(), &holdBody)

	pruneRec := doJSONRequest(srv, http.MethodPost, "/api/v1/retention/prune", map[string]any{
		"retention_days": 30, "dry_run": false,
	}, nil, cookie)
	if pruneRec.Code != http.StatusOK {
		t.Fatalf("POST /retention/prune = %d: %s", pruneRec.Code, pruneRec.Body.String())
	}
	var pruneBody struct {
		Run struct {
			SkippedDueToLegalHold bool `json:"skipped_due_to_legal_hold"`
		} `json:"run"`
	}
	_ = json.Unmarshal(pruneRec.Body.Bytes(), &pruneBody)
	if !pruneBody.Run.SkippedDueToLegalHold {
		t.Fatalf("expected retention prune skipped due to legal hold: %s", pruneRec.Body.String())
	}

	relRec := doJSONRequest(srv, http.MethodPost, "/api/v1/retention/legal-holds/"+holdBody.LegalHold.ID+"/release", nil, nil, cookie)
	if relRec.Code != http.StatusOK {
		t.Fatalf("release legal hold = %d: %s", relRec.Code, relRec.Body.String())
	}

	// Evidence pack generation returns disclaimer and digest.
	packRec := doJSONRequest(srv, http.MethodPost, "/api/v1/reports/evidence-pack", map[string]any{"profile": "soc2"}, nil, cookie)
	if packRec.Code != http.StatusOK || !strings.Contains(strings.ToLower(packRec.Body.String()), "not legal advice") {
		t.Fatalf("POST /reports/evidence-pack = %d: %s", packRec.Code, packRec.Body.String())
	}

	// Access policy validates CIDR and enforces client IP restriction.
	badCIDR := doJSONRequest(srv, http.MethodPut, "/api/v1/iam/access-policy", map[string]any{
		"allowed_cidrs": []string{"not-a-cidr"}, "max_session_hours": 24,
	}, nil, cookie)
	if badCIDR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid CIDR, got %d", badCIDR.Code)
	}
	restrict := doJSONRequest(srv, http.MethodPut, "/api/v1/iam/access-policy", map[string]any{
		"allowed_cidrs": []string{"203.0.113.0/24"}, "max_session_hours": 24, "break_glass_audit": true,
	}, nil, cookie)
	if restrict.Code != http.StatusOK {
		t.Fatalf("PUT /iam/access-policy = %d: %s", restrict.Code, restrict.Body.String())
	}
	// httptest default RemoteAddr 192.0.2.1 is outside 203.0.113.0/24 -> 403.
	blocked := doJSONRequest(srv, http.MethodGet, "/api/v1/iam/access-policy", nil, nil, cookie)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 outside allowed_cidrs, got %d: %s", blocked.Code, blocked.Body.String())
	}
}
