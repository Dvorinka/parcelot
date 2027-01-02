//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
)

func TestSSVCEvaluateAndCVSSv4DB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-ssvc-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/intelligence/ssvc/evaluate", map[string]any{
		"severity":       "HIGH",
		"kev_exploited":  true,
		"cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("ssvc evaluate=%d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Decision    string   `json:"decision"`
		CVSSV4Score *float64 `json:"cvss_v4_score"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Decision != "Act" || got.CVSSV4Score == nil || *got.CVSSV4Score < 9.0 {
		t.Fatalf("unexpected ssvc response: %+v", got)
	}

	// Verify /api/v1/findings returns 200 cleanly with the extended struct.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings", nil, nil, cookie)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /findings=%d %s", listRec.Code, listRec.Body.String())
	}
}
