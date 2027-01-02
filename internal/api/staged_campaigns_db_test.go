//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestStagedCampaignPauseRollbackMitigationRetireAndEffectivenessDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-camp-pw-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	// Create a project and a draft mitigation rule.
	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "camp-app-" + uuid.NewString()[:8], Name: "camp-app",
		Provider: "github", RepoFullName: "org/camp-app", RepoURL: "https://example.invalid/camp-app",
		DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	mitRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/mitigation-rules", map[string]any{
		"vulnerability_id":  "CVE-2026-9901",
		"package_name":      "express",
		"ecosystem":         "npm",
		"installed_version": "4.17.1",
		"fixed_version":     "4.19.2",
		"target":            "uri",
		"pattern":           "proto",
		"ttl_hours":         24,
	}, nil, cookie)
	if mitRec.Code != http.StatusCreated {
		t.Fatalf("create mitigation = %d: %s", mitRec.Code, mitRec.Body.String())
	}
	var mitBody struct {
		MitigationRule struct {
			ID string `json:"id"`
		} `json:"mitigation_rule"`
	}
	if err := json.Unmarshal(mitRec.Body.Bytes(), &mitBody); err != nil {
		t.Fatal(err)
	}

	// Create campaign 1 and test failed verification -> pause -> rollback.
	c1Rec := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/plan", map[string]any{
		"name": "wave-pause-test", "grouping": "ecosystem", "max_projects": 5,
	}, nil, cookie)
	if c1Rec.Code != http.StatusCreated && c1Rec.Code != http.StatusOK {
		t.Fatalf("create campaign 1 = %d: %s", c1Rec.Code, c1Rec.Body.String())
	}
	var c1Body struct {
		Campaign struct {
			ID string `json:"id"`
		} `json:"campaign"`
	}
	if err := json.Unmarshal(c1Rec.Body.Bytes(), &c1Body); err != nil {
		t.Fatal(err)
	}
	c1ID := c1Body.Campaign.ID

	adv := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c1ID+"/advance", map[string]any{"note": "start canary"}, nil, cookie)
	if adv.Code != http.StatusOK {
		t.Fatalf("advance canary = %d: %s", adv.Code, adv.Body.String())
	}
	adv = doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c1ID+"/advance", map[string]any{"note": "start verifying"}, nil, cookie)
	if adv.Code != http.StatusOK {
		t.Fatalf("advance verifying = %d: %s", adv.Code, adv.Body.String())
	}
	// Cannot advance past verifying before verification passes.
	blockedAdv := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c1ID+"/advance", map[string]any{}, nil, cookie)
	if blockedAdv.Code != http.StatusConflict {
		t.Fatalf("expected 409 advancing unverified campaign, got %d: %s", blockedAdv.Code, blockedAdv.Body.String())
	}
	// Failed verification auto-pauses rollout.
	failVer := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c1ID+"/verify", map[string]any{
		"passed": false, "note": "integration test failed",
	}, nil, cookie)
	if failVer.Code != http.StatusOK {
		t.Fatalf("verify fail = %d: %s", failVer.Code, failVer.Body.String())
	}
	var fv struct {
		Campaign struct {
			RolloutStage string `json:"rollout_stage"`
		} `json:"campaign"`
	}
	_ = json.Unmarshal(failVer.Body.Bytes(), &fv)
	if fv.Campaign.RolloutStage != "paused" {
		t.Fatalf("expected paused stage on failed verification, got %s", fv.Campaign.RolloutStage)
	}
	rb := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c1ID+"/rollback", map[string]any{"reason": "reverted canary"}, nil, cookie)
	if rb.Code != http.StatusOK {
		t.Fatalf("rollback = %d: %s", rb.Code, rb.Body.String())
	}

	// Create campaign 2, link mitigation rule, verify pass -> mitigation auto-retires.
	c2Rec := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/plan", map[string]any{
		"name": "wave-retire-test", "grouping": "ecosystem", "max_projects": 5,
	}, nil, cookie)
	var c2Body struct {
		Campaign struct {
			ID string `json:"id"`
		} `json:"campaign"`
	}
	_ = json.Unmarshal(c2Rec.Body.Bytes(), &c2Body)
	c2ID := c2Body.Campaign.ID

	link := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c2ID+"/link-mitigation", map[string]any{
		"mitigation_rule_id": mitBody.MitigationRule.ID,
	}, nil, cookie)
	if link.Code != http.StatusOK {
		t.Fatalf("link mitigation = %d: %s", link.Code, link.Body.String())
	}
	passVer := doJSONRequest(srv, http.MethodPost, "/api/v1/updates/portfolio/campaigns/"+c2ID+"/verify", map[string]any{
		"passed": true, "note": "patched and verified",
	}, nil, cookie)
	if passVer.Code != http.StatusOK {
		t.Fatalf("verify pass = %d: %s", passVer.Code, passVer.Body.String())
	}
	var pv struct {
		MitigationsRetired int `json:"mitigations_retired"`
	}
	_ = json.Unmarshal(passVer.Body.Bytes(), &pv)
	if pv.MitigationsRetired != 1 {
		t.Fatalf("expected 1 mitigation retired, got %d (%s)", pv.MitigationsRetired, passVer.Body.String())
	}

	// Effectiveness report reflects real database rows.
	eff := doJSONRequest(srv, http.MethodGet, "/api/v1/reports/remediation-effectiveness", nil, nil, cookie)
	if eff.Code != http.StatusOK {
		t.Fatalf("effectiveness = %d: %s", eff.Code, eff.Body.String())
	}
	var effBody struct {
		Report struct {
			TotalCampaigns      int `json:"total_campaigns"`
			RolledBackCampaigns int `json:"rolled_back_campaigns"`
			MitigationsRetired  int `json:"mitigations_retired"`
		} `json:"report"`
	}
	_ = json.Unmarshal(eff.Body.Bytes(), &effBody)
	if effBody.Report.TotalCampaigns != 2 || effBody.Report.RolledBackCampaigns != 1 || effBody.Report.MitigationsRetired != 1 {
		t.Fatalf("unexpected effectiveness report: %+v", effBody.Report)
	}
}
