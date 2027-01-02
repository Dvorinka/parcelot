//go:build dbtest

package api

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
)

func computeTestTOTP(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", code)
}

func TestPaCAdmissionCasesMFAAndAuditChainDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-w6-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	// 1. Policy-as-code bundle upsert, simulate, admission deny/allow/exemption.
	bundleRaw := `
schema: parcelot.policy.v1
name: prod-gate
fail_mode: fail_closed
block_reachable_kev: true
exemptions:
  - id: ex-1
    target: prod/canary
    reason: temporary rollback window
    expires_at: "2099-01-01T00:00:00Z"
`
	bRec := doJSONRequest(srv, http.MethodPost, "/api/v1/policy-as-code/bundles", map[string]any{
		"name": "prod-gate", "format": "yaml", "raw": bundleRaw,
	}, nil, cookie)
	if bRec.Code != http.StatusOK {
		t.Fatalf("upsert bundle = %d: %s", bRec.Code, bRec.Body.String())
	}
	denyRec := doJSONRequest(srv, http.MethodPost, "/api/v1/admission/evaluate", map[string]any{
		"bundle_name": "prod-gate",
		"facts": map[string]any{
			"cluster_name": "prod-1", "namespace": "prod", "workload_name": "api",
			"image_digests": []string{"sha256:deadbeef"}, "reachable_kev_count": 1,
		},
	}, nil, cookie)
	if denyRec.Code != http.StatusOK {
		t.Fatalf("admission deny = %d: %s", denyRec.Code, denyRec.Body.String())
	}
	var denyBody struct {
		Decision struct {
			Allowed bool `json:"allowed"`
		} `json:"decision"`
	}
	_ = json.Unmarshal(denyRec.Body.Bytes(), &denyBody)
	if denyBody.Decision.Allowed {
		t.Fatalf("expected admission denied for reachable_kev_count=1: %s", denyRec.Body.String())
	}
	exRec := doJSONRequest(srv, http.MethodPost, "/api/v1/admission/evaluate", map[string]any{
		"bundle_name": "prod-gate",
		"facts": map[string]any{
			"cluster_name": "prod-1", "namespace": "prod", "workload_name": "canary",
			"image_digests": []string{"sha256:deadbeef"}, "reachable_kev_count": 1,
		},
	}, nil, cookie)
	if exRec.Code != http.StatusOK {
		t.Fatalf("admission exempt = %d: %s", exRec.Code, exRec.Body.String())
	}
	var exBody struct {
		Decision struct {
			Allowed     bool   `json:"allowed"`
			ExemptionID string `json:"exemption_id"`
		} `json:"decision"`
	}
	_ = json.Unmarshal(exRec.Body.Bytes(), &exBody)
	if !exBody.Decision.Allowed || exBody.Decision.ExemptionID != "ex-1" {
		t.Fatalf("expected admission allowed via ex-1, got: %s", exRec.Body.String())
	}

	// 2. AI model artifact scan detects unsafe pickle global/reduce opcodes.
	mRec := doJSONRequest(srv, http.MethodPost, "/api/v1/aibom/scan-model", map[string]any{
		"filename": "model.pkl", "content_b64": "Y3Bvc2l4CnN5c3RlbQo=", "has_signature": false,
	}, nil, cookie)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "pickle") {
		t.Fatalf("expected pickle finding, got %d: %s", mRec.Code, mRec.Body.String())
	}

	// 3. MCP gateway policy denies disallowed tool.
	gPol := doJSONRequest(srv, http.MethodPut, "/api/v1/mcp-gateway/policies", map[string]any{
		"server_name": "ext-mcp", "allowed_tools": []string{"read_doc"}, "denied_tools": []string{"exec_shell"},
		"max_rpm": 30, "require_aarts": true, "enabled": true,
	}, nil, cookie)
	if gPol.Code != http.StatusOK {
		t.Fatalf("put gateway policy = %d: %s", gPol.Code, gPol.Body.String())
	}
	gEval := doJSONRequest(srv, http.MethodPost, "/api/v1/mcp-gateway/evaluate", map[string]any{
		"server_name": "ext-mcp", "tool_name": "exec_shell", "payload": "echo hi", "current_rpm": 1,
	}, nil, cookie)
	if gEval.Code != http.StatusOK || strings.Contains(gEval.Body.String(), `"allowed":true`) {
		t.Fatalf("expected gateway deny, got %d: %s", gEval.Code, gEval.Body.String())
	}

	// 4. Security cases CRUD + comment + ticket payload export.
	cRec := doJSONRequest(srv, http.MethodPost, "/api/v1/cases", map[string]any{
		"title": "Critical OpenSSL triage", "description": "Verify prod containers", "severity": "CRITICAL", "sla_hours": 24,
		"finding_refs": []string{"CVE-2026-9999"},
	}, nil, cookie)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create case = %d: %s", cRec.Code, cRec.Body.String())
	}
	var cb struct {
		Case struct {
			ID string `json:"id"`
		} `json:"case"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &cb)
	cmRec := doJSONRequest(srv, http.MethodPost, "/api/v1/cases/"+cb.Case.ID+"/comments", map[string]any{"body": "Patched canary"}, nil, cookie)
	if cmRec.Code != http.StatusCreated {
		t.Fatalf("add comment = %d: %s", cmRec.Code, cmRec.Body.String())
	}
	missingCm := doJSONRequest(srv, http.MethodPost, "/api/v1/cases/00000000-0000-0000-0000-000000000099/comments", map[string]any{"body": "cross-tenant probe"}, nil, cookie)
	if missingCm.Code != http.StatusNotFound {
		t.Fatalf("expected 404 commenting on missing/foreign case, got %d: %s", missingCm.Code, missingCm.Body.String())
	}
	uRec := doJSONRequest(srv, http.MethodPatch, "/api/v1/cases/"+cb.Case.ID, map[string]any{"status": "mitigated", "external_tracker": "linear", "external_ref": "TDV-42"}, nil, cookie)
	if uRec.Code != http.StatusOK || !strings.Contains(uRec.Body.String(), "mitigated") {
		t.Fatalf("patch case = %d: %s", uRec.Code, uRec.Body.String())
	}
	tkRec := doJSONRequest(srv, http.MethodPost, "/api/v1/cases/"+cb.Case.ID+"/ticket-payload", map[string]any{"tracker": "jira"}, nil, cookie)
	if tkRec.Code != http.StatusOK || !strings.Contains(tkRec.Body.String(), "Critical OpenSSL triage") {
		t.Fatalf("ticket payload = %d: %s", tkRec.Code, tkRec.Body.String())
	}

	// 5. MFA TOTP enroll + verify + passkey challenge + step-up token.
	enRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/mfa/totp/enroll", map[string]any{}, nil, cookie)
	if enRec.Code != http.StatusOK {
		t.Fatalf("totp enroll = %d: %s", enRec.Code, enRec.Body.String())
	}
	var enb struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(enRec.Body.Bytes(), &enb)
	code := computeTestTOTP(t, enb.Secret, time.Now().UTC())
	vRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/mfa/totp/verify", map[string]any{"code": code}, nil, cookie)
	if vRec.Code != http.StatusOK {
		t.Fatalf("totp verify = %d: %s", vRec.Code, vRec.Body.String())
	}
	pkRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/mfa/passkey/begin", map[string]any{}, nil, cookie)
	if pkRec.Code != http.StatusOK || !strings.Contains(pkRec.Body.String(), "challenge") {
		t.Fatalf("passkey begin = %d: %s", pkRec.Code, pkRec.Body.String())
	}
	suRec := doJSONRequest(srv, http.MethodPost, "/api/v1/auth/step-up", map[string]any{"purpose": "break_glass"}, nil, cookie)
	if suRec.Code != http.StatusOK || !strings.Contains(suRec.Body.String(), "stepup_token") {
		t.Fatalf("step-up = %d: %s", suRec.Code, suRec.Body.String())
	}

	// 6. Tamper-evident audit hash chain verifies clean, then detects direct SQL mutation.
	okChain := doJSONRequest(srv, http.MethodGet, "/api/v1/audit-events/verify", nil, nil, cookie)
	if okChain.Code != http.StatusOK || !strings.Contains(okChain.Body.String(), `"valid":true`) {
		t.Fatalf("expected valid audit chain, got %d: %s", okChain.Code, okChain.Body.String())
	}
	var targetSeq int64
	if err := st.Pool().QueryRow(ctx, `SELECT MIN(chain_seq) FROM audit_events WHERE org_id = $1 AND chain_seq IS NOT NULL`, owner.OrgID).Scan(&targetSeq); err != nil {
		t.Fatalf("select target audit seq: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE audit_events SET subject = 'tampered-row' WHERE org_id = $1 AND chain_seq = $2`, owner.OrgID, targetSeq); err != nil {
		t.Fatalf("tamper audit_events: %v", err)
	}
	badChain := doJSONRequest(srv, http.MethodGet, "/api/v1/audit-events/verify", nil, nil, cookie)
	if badChain.Code != http.StatusOK {
		t.Fatalf("verify tampered chain = %d: %s", badChain.Code, badChain.Body.String())
	}
	var cbRes struct {
		Valid       bool  `json:"valid"`
		BrokenAtSeq int64 `json:"broken_at_seq"`
	}
	_ = json.Unmarshal(badChain.Body.Bytes(), &cbRes)
	if cbRes.Valid || cbRes.BrokenAtSeq != targetSeq {
		t.Fatalf("expected invalid chain broken_at_seq=%d, got %+v (%s)", targetSeq, cbRes, badChain.Body.String())
	}
}
