//go:build dbtest

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/dvorinka/parcelot/internal/upgradeconfidence"
)

func TestGetUpgradeConfidenceDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	srv := New(&config.Config{
		Env:        "development",
		SessionTTL: time.Hour,
	}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Use a unique package name so the release cache from other tests does not interfere.
	pkg := "api-pkg-" + uuid.NewString()[:8]

	// Cache a release timestamp so the handler does not attempt a live fetch.
	releasedAt := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	if err := st.CacheReleaseInfo(ctx, upgradeconfidence.ReleaseInfo{
		Ecosystem:   "npm",
		PackageName: pkg,
		Version:     "4.21.0",
		ReleasedAt:  &releasedAt,
		Source:      "registry.npmjs.org",
	}); err != nil {
		t.Fatalf("CacheReleaseInfo: %v", err)
	}

	t.Run("missing params returns 400", func(t *testing.T) {
		rec := doJSONRequest(srv, http.MethodGet, "/api/v1/upgrade-confidence?ecosystem=npm", nil, nil, cookie)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid exclude_project_id returns 400", func(t *testing.T) {
		rec := doJSONRequest(srv, http.MethodGet,
			fmt.Sprintf("/api/v1/upgrade-confidence?ecosystem=npm&package_name=%s&from_version=4.18.0&to_version=4.21.0&exclude_project_id=not-a-uuid", pkg),
			nil, nil, cookie)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("returns semver distance and cached release age", func(t *testing.T) {
		rec := doJSONRequest(srv, http.MethodGet,
			fmt.Sprintf("/api/v1/upgrade-confidence?ecosystem=npm&package_name=%s&from_version=4.18.0&to_version=4.21.0", pkg),
			nil, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Facts store.UpgradeConfidenceFacts `json:"facts"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		f := body.Facts
		if f.Ecosystem != "npm" || f.PackageName != pkg {
			t.Errorf("ecosystem/package = %s/%s", f.Ecosystem, f.PackageName)
		}
		if !f.SemverDistance.Parseable {
			t.Error("expected parseable semver distance")
		}
		if f.SemverDistance.UpdateType != "minor" {
			t.Errorf("UpdateType = %q, want minor", f.SemverDistance.UpdateType)
		}
		if f.SemverDistance.MinorsBehind != 3 {
			t.Errorf("MinorsBehind = %d, want 3", f.SemverDistance.MinorsBehind)
		}
		if f.ReleaseAge == nil {
			t.Fatal("ReleaseAge should be populated from cache")
		}
		if f.ReleaseAge.ReleasedAt == nil || !f.ReleaseAge.ReleasedAt.Equal(releasedAt) {
			t.Errorf("ReleasedAt = %v, want %v", f.ReleaseAge.ReleasedAt, releasedAt)
		}
		if f.ReleaseAge.Source != "registry.npmjs.org" {
			t.Errorf("Source = %q, want registry.npmjs.org", f.ReleaseAge.Source)
		}
		if len(f.OtherRepositories) != 0 {
			t.Errorf("OtherRepositories should be empty, got %d", len(f.OtherRepositories))
		}
	})

	t.Run("unparseable versions return unknown distance", func(t *testing.T) {
		rec := doJSONRequest(srv, http.MethodGet,
			fmt.Sprintf("/api/v1/upgrade-confidence?ecosystem=npm&package_name=%s&from_version=latest&to_version=abc", pkg),
			nil, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Facts store.UpgradeConfidenceFacts `json:"facts"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Facts.SemverDistance.Parseable {
			t.Error("expected unparseable")
		}
		if body.Facts.SemverDistance.UpdateType != "unknown" {
			t.Errorf("UpdateType = %q, want unknown", body.Facts.SemverDistance.UpdateType)
		}
	})

	t.Run("unauthenticated returns 401", func(t *testing.T) {
		rec := doJSONRequest(srv, http.MethodGet,
			"/api/v1/upgrade-confidence?ecosystem=npm&package_name=express&from_version=1.0.0&to_version=2.0.0",
			nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
		}
	})
}
