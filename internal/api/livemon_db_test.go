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

func TestLiveMonitoringUnverifiedRefusalDriftSensorAndCorrelationDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-live-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	// Create unverified asset -> check MUST fail closed with 403.
	createRec := doJSONRequest(srv, http.MethodPost, "/api/v1/live/assets", map[string]any{
		"kind": "domain", "value": "app.example.invalid",
	}, nil, cookie)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /live/assets = %d: %s", createRec.Code, createRec.Body.String())
	}
	var ab struct {
		Asset struct {
			ID string `json:"id"`
		} `json:"asset"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &ab)
	refused := doJSONRequest(srv, http.MethodPost, "/api/v1/live/assets/"+ab.Asset.ID+"/check", map[string]any{
		"check_kind": "dns", "dns": map[string]string{"A": "198.51.100.1"},
	}, nil, cookie)
	if refused.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unverified asset refused, got %d: %s", refused.Code, refused.Body.String())
	}

	// Verify asset -> DNS drift check succeeds.
	verRec := doJSONRequest(srv, http.MethodPost, "/api/v1/live/assets/"+ab.Asset.ID+"/verify", map[string]any{"method": "dns_txt"}, nil, cookie)
	if verRec.Code != http.StatusOK {
		t.Fatalf("verify asset = %d: %s", verRec.Code, verRec.Body.String())
	}
	chk := doJSONRequest(srv, http.MethodPost, "/api/v1/live/assets/"+ab.Asset.ID+"/check", map[string]any{
		"check_kind": "dns",
		"prev_dns":   map[string]string{"A": "198.51.100.1"},
		"dns":        map[string]string{"A": "198.51.100.2"},
	}, nil, cookie)
	if chk.Code != http.StatusOK {
		t.Fatalf("dns check = %d: %s", chk.Code, chk.Body.String())
	}

	// Sensor registration & token-authenticated passive alert ingest.
	sRec := doJSONRequest(srv, http.MethodPost, "/api/v1/live/sensors", map[string]any{"name": "lan-sensor-1"}, nil, cookie)
	if sRec.Code != http.StatusCreated {
		t.Fatalf("POST /live/sensors = %d: %s", sRec.Code, sRec.Body.String())
	}
	var sb struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(sRec.Body.Bytes(), &sb)
	ingRec := doJSONRequest(srv, http.MethodPost, "/api/v1/live/sensors/ingest", map[string]any{
		"alerts": []map[string]any{{"title": "Gateway MAC changed", "severity": "CRITICAL"}},
	}, map[string]string{"Authorization": "Bearer " + sb.Token})
	if ingRec.Code != http.StatusOK {
		t.Fatalf("sensor ingest = %d: %s", ingRec.Code, ingRec.Body.String())
	}

	// Correlation creates CRITICAL alert combining asset + KEV + drift + sensor.
	cor := doJSONRequest(srv, http.MethodPost, "/api/v1/live/correlate", map[string]any{
		"asset_id": ab.Asset.ID, "kev_vuln_ids": []string{"CVE-2026-5555"}, "drift_count": 1, "sensor_alerts": 1,
	}, nil, cookie)
	if cor.Code != http.StatusCreated {
		t.Fatalf("correlate = %d: %s", cor.Code, cor.Body.String())
	}
}
