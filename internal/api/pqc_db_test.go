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

func TestPQCCBOMScanCycloneDXHNDLAndMigrationPlanDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-pqc-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080", CryptoPolicy: "hybrid_preferred"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	// Scan sample crypto code -> 201.
	scanRec := doJSONRequest(srv, http.MethodPost, "/api/v1/pqc/cbom/scan", map[string]any{
		"target": "sample-service",
		"files": map[string]string{
			"auth.go": "import \"crypto/md5\"\nconst jwtAlg = \"RS256\"\nconst k = \"X25519MLKEM768\"\n",
		},
	}, nil, cookie)
	if scanRec.Code != http.StatusCreated {
		t.Fatalf("cbom scan=%d %s", scanRec.Code, scanRec.Body.String())
	}
	if !strings.Contains(scanRec.Body.String(), "weak_classical") || !strings.Contains(scanRec.Body.String(), "quantum_vulnerable_shor") {
		t.Fatalf("missing expected classifications: %s", scanRec.Body.String())
	}

	// CycloneDX 1.6 download.
	cdxRec := doJSONRequest(srv, http.MethodGet, "/api/v1/pqc/cbom/latest?format=cyclonedx", nil, nil, cookie)
	if cdxRec.Code != http.StatusOK {
		t.Fatalf("cyclonedx=%d %s", cdxRec.Code, cdxRec.Body.String())
	}
	var cdx struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(cdxRec.Body.Bytes(), &cdx); err != nil {
		t.Fatal(err)
	}
	if cdx.BOMFormat != "CycloneDX" || cdx.SpecVersion != "1.6" {
		t.Fatalf("unexpected cyclonedx header: %+v", cdx)
	}

	// HNDL scenario endpoint.
	hndlRec := doJSONRequest(srv, http.MethodPost, "/api/v1/pqc/hndl", map[string]any{
		"data_shelf_life_years": 8,
		"migration_years":       4,
		"crqc_horizon_years":    10,
	}, nil, cookie)
	if hndlRec.Code != http.StatusOK || !strings.Contains(hndlRec.Body.String(), `"at_risk":true`) {
		t.Fatalf("hndl=%d %s", hndlRec.Code, hndlRec.Body.String())
	}

	// Migration plan returns prioritized steps + disclaimer.
	planRec := doJSONRequest(srv, http.MethodGet, "/api/v1/pqc/migration-plan", nil, nil, cookie)
	if planRec.Code != http.StatusOK {
		t.Fatalf("plan=%d %s", planRec.Code, planRec.Body.String())
	}
	var plan struct {
		Disclaimer string `json:"disclaimer"`
		Steps      []any  `json:"steps"`
	}
	if err := json.Unmarshal(planRec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) < 3 || !strings.Contains(plan.Disclaimer, "not legal advice") {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}
