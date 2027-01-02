//go:build dbtest

package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestAirgapSecurityBundleRoundTripFreshnessAndTamperDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-secbundle-pw-1234"
	orgA := seedAuthOrgUser(t, st, ctx, pw)
	orgB := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookieA := sessionCookieFromLogin(t, srv, orgA.Email, pw)
	cookieB := sessionCookieFromLogin(t, srv, orgB.Email, pw)

	kp, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(48 * time.Hour)

	// Seed YARA, ClamAV metadata, and threat feed in org A.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/malware/rule-sets", map[string]any{
		"name": "yara-bundle", "kind": "yara", "version": "1.0.0", "license": "MIT", "attribution": "Parcelot",
		"content": "rule Demo {\nstrings:\n$a = \"marker\"\ncondition:\n$a\n}", "expires_at": exp,
	}, nil, cookieA); rec.Code != http.StatusOK {
		t.Fatalf("seed yara=%d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/malware/rule-sets", map[string]any{
		"name": "clamav-meta", "kind": "clamav", "version": "27001", "license": "GPL-2.0-only", "attribution": "ClamAV",
		"content": `{"sigs":1}`, "expires_at": exp,
	}, nil, cookieA); rec.Code != http.StatusOK {
		t.Fatalf("seed clamav=%d %s", rec.Code, rec.Body.String())
	}
	feedRec := doJSONRequest(srv, http.MethodPost, "/api/v1/threat-indicators/feeds", map[string]any{
		"name": "bundle-iocs", "license": "CC0", "attribution": "Fixture", "freshness_slo_hours": 12,
	}, nil, cookieA)
	if feedRec.Code != http.StatusOK {
		t.Fatalf("seed feed=%d %s", feedRec.Code, feedRec.Body.String())
	}
	var feedResp struct {
		Feed store.ThreatIndicatorFeedRecord `json:"feed"`
	}
	if err := json.Unmarshal(feedRec.Body.Bytes(), &feedResp); err != nil {
		t.Fatal(err)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/threat-indicators", map[string]any{
		"feed_id": feedResp.Feed.ID.String(),
		"indicators": []map[string]any{
			{"indicator_type": "domain", "value": "drop.evil.invalid", "confidence": "high", "severity": "CRITICAL", "expires_at": exp},
		},
	}, nil, cookieA); rec.Code != http.StatusOK {
		t.Fatalf("seed indicators=%d %s", rec.Code, rec.Body.String())
	}

	// Export from org A.
	expRec := doJSONRequest(srv, http.MethodPost, "/api/v1/airgap/security-bundles/export", map[string]any{
		"private_key_pem": kp.PrivateKeyPEM,
	}, nil, cookieA)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export=%d %s", expRec.Code, expRec.Body.String())
	}
	var expResp struct {
		BundleBase64 string `json:"bundle_base64"`
	}
	if err := json.Unmarshal(expRec.Body.Bytes(), &expResp); err != nil {
		t.Fatal(err)
	}
	rawBundle, err := base64.StdEncoding.DecodeString(expResp.BundleBase64)
	if err != nil {
		t.Fatal(err)
	}

	// Tampered bundle into org B must fail 400 and write zero rows.
	tampered := append([]byte{}, rawBundle...)
	tampered[len(tampered)/2] ^= 0xff
	badRec := doJSONRequest(srv, http.MethodPost, "/api/v1/airgap/security-bundles/import", map[string]any{
		"public_key_pem": kp.PublicKeyPEM,
		"bundle_base64":  base64.StdEncoding.EncodeToString(tampered),
	}, nil, cookieB)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered bundle, got %d %s", badRec.Code, badRec.Body.String())
	}
	if rulesB, err := st.ListMalwareRuleSets(ctx, orgB.OrgID); err != nil || len(rulesB) != 0 {
		t.Fatalf("tampered import wrote rules to org B: err=%v len=%d", err, len(rulesB))
	}
	if feedsB, err := st.ListThreatIndicatorFeeds(ctx, orgB.OrgID); err != nil || len(feedsB) != 0 {
		t.Fatalf("tampered import wrote feeds to org B: err=%v len=%d", err, len(feedsB))
	}

	// Valid bundle import into org B succeeds.
	impRec := doJSONRequest(srv, http.MethodPost, "/api/v1/airgap/security-bundles/import", map[string]any{
		"public_key_pem": kp.PublicKeyPEM,
		"bundle_base64":  expResp.BundleBase64,
	}, nil, cookieB)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import=%d %s", impRec.Code, impRec.Body.String())
	}
	if rulesB, err := st.ListMalwareRuleSets(ctx, orgB.OrgID); err != nil || len(rulesB) != 2 {
		t.Fatalf("expected 2 rules in org B, err=%v len=%d", err, len(rulesB))
	}
	if feedsB, err := st.ListThreatIndicatorFeeds(ctx, orgB.OrgID); err != nil || len(feedsB) != 1 {
		t.Fatalf("expected 1 feed in org B, err=%v len=%d", err, len(feedsB))
	}

	// Freshness summary in org B reports exact counts and zero stale items.
	freshRec := doJSONRequest(srv, http.MethodGet, "/api/v1/airgap/security-bundles/freshness", nil, nil, cookieB)
	if freshRec.Code != http.StatusOK {
		t.Fatalf("freshness=%d %s", freshRec.Code, freshRec.Body.String())
	}
	var fresh struct {
		YARA struct {
			Total int `json:"total"`
			Stale int `json:"stale"`
		} `json:"yara_rule_sets"`
		ClamAV struct {
			Total int `json:"total"`
			Stale int `json:"stale"`
		} `json:"clamav_metadata"`
		ThreatFeeds struct {
			Total int `json:"total"`
			Stale int `json:"stale"`
		} `json:"threat_feeds"`
	}
	if err := json.Unmarshal(freshRec.Body.Bytes(), &fresh); err != nil {
		t.Fatal(err)
	}
	if fresh.YARA.Total != 1 || fresh.ClamAV.Total != 1 || fresh.ThreatFeeds.Total != 1 || fresh.YARA.Stale != 0 || fresh.ThreatFeeds.Stale != 0 {
		t.Fatalf("unexpected freshness: %+v", fresh)
	}
}
