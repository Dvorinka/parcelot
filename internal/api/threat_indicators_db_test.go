//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestThreatIndicatorsExactMatchExpiryAndBenignCleanDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-ioc-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	feedRec := doJSONRequest(srv, http.MethodPost, "/api/v1/threat-indicators/feeds", map[string]any{
		"name": "local-iocs", "license": "CC0", "attribution": "Internal Fixture", "freshness_slo_hours": 12,
	}, nil, cookie)
	if feedRec.Code != http.StatusOK {
		t.Fatalf("feed upsert=%d %s", feedRec.Code, feedRec.Body.String())
	}
	var feedBody struct {
		Feed store.ThreatIndicatorFeedRecord `json:"feed"`
	}
	if err := json.Unmarshal(feedRec.Body.Bytes(), &feedBody); err != nil {
		t.Fatal(err)
	}

	past := time.Now().UTC().Add(-48 * time.Hour)
	future := time.Now().UTC().Add(48 * time.Hour)
	indRec := doJSONRequest(srv, http.MethodPost, "/api/v1/threat-indicators", map[string]any{
		"feed_id": feedBody.Feed.ID.String(),
		"indicators": []map[string]any{
			{"indicator_type": "domain", "value": "c2.badactor.biz", "confidence": "high", "severity": "CRITICAL", "expires_at": future},
			{"indicator_type": "ip", "value": "198.51.100.77", "confidence": "medium", "severity": "HIGH", "expires_at": past},
		},
	}, nil, cookie)
	if indRec.Code != http.StatusOK {
		t.Fatalf("indicators upsert=%d %s", indRec.Code, indRec.Body.String())
	}

	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "ioc-" + uuid.NewString()[:8], Name: "ioc-app",
		Provider: "git", RepoFullName: "example/ioc-app", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Clean benign fixture stays clean.
	cleanRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/threat-indicators/scan", map[string]any{
		"files": map[string]string{"docs/readme.md": "visit https://example.com or http://127.0.0.1:8080 and 10.0.0.1"},
	}, nil, cookie)
	if cleanRec.Code != http.StatusOK || !strings.Contains(cleanRec.Body.String(), `"matches":[]`) {
		t.Fatalf("clean scan=%d %s", cleanRec.Code, cleanRec.Body.String())
	}

	// Matched fixture records exact hit + marks expired entry stale.
	hitRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/threat-indicators/scan", map[string]any{
		"files": map[string]string{"cfg.yaml": "c2: https://c2.badactor.biz/ping\nfallback: 198.51.100.77\n"},
	}, nil, cookie)
	if hitRec.Code != http.StatusOK {
		t.Fatalf("hit scan=%d %s", hitRec.Code, hitRec.Body.String())
	}
	var hitBody struct {
		Matches []store.ThreatIndicatorMatchRecord `json:"matches"`
	}
	if err := json.Unmarshal(hitRec.Body.Bytes(), &hitBody); err != nil {
		t.Fatal(err)
	}
	if len(hitBody.Matches) != 2 {
		t.Fatalf("matches = %d, want 2: %+v", len(hitBody.Matches), hitBody.Matches)
	}
	staleCount := 0
	for _, m := range hitBody.Matches {
		if m.Stale {
			staleCount++
		}
	}
	if staleCount != 1 {
		t.Fatalf("staleCount = %d, want 1", staleCount)
	}
}
