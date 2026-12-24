//go:build dbtest

package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
)

// Validates that the portfolio findings endpoints accept the environment
// filter and environment sort, and reject invalid values with 400.
func TestPortfolioFindingsEnvironmentParamsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	_ = ctx
	password := "parcelot-dbtest-pass-1234"
	user := seedAuthOrgUser(t, st, ctx, password)

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour}, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)

	paths := []string{"/api/v1/findings", "/api/v1/findings/packages", "/api/v1/findings/advisories"}

	// Invalid environment values must be rejected on all three endpoints.
	for _, path := range paths {
		if bad := doJSONRequest(srv, http.MethodGet, path+"?environment=prod", nil, nil, cookie); bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "invalid_environment") {
			t.Fatalf("expected 400 invalid_environment on %s, got %d: %s", path, bad.Code, bad.Body.String())
		}
	}

	// Valid environment values must be accepted (empty result set is fine).
	for _, env := range []string{"production", "staging", "development", "unknown"} {
		for _, path := range paths {
			if rec := doJSONRequest(srv, http.MethodGet, path+"?environment="+env, nil, nil, cookie); rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for %s?environment=%s, got %d: %s", path, env, rec.Code, rec.Body.String())
			}
		}
	}

	// sort=environment must be accepted on all three endpoints.
	for _, path := range paths {
		if rec := doJSONRequest(srv, http.MethodGet, path+"?sort=environment", nil, nil, cookie); rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s?sort=environment, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Invalid sort values must still be rejected.
	for _, path := range paths {
		if bad := doJSONRequest(srv, http.MethodGet, path+"?sort=bogus", nil, nil, cookie); bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "invalid_sort") {
			t.Fatalf("expected 400 invalid_sort on %s, got %d: %s", path, bad.Code, bad.Body.String())
		}
	}

	// Combined environment filter + sort must work together.
	for _, path := range paths {
		if rec := doJSONRequest(srv, http.MethodGet, path+"?environment=production&sort=environment", nil, nil, cookie); rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s?environment=production&sort=environment, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}
