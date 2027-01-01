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
	"github.com/dvorinka/parcelot/internal/secfinding"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestSecurityTaxonomyPolicyRulesQuarantineAndRedactionDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-secpol-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	taxRec := doJSONRequest(srv, http.MethodGet, "/api/v1/security/taxonomy", nil, nil, cookie)
	if taxRec.Code != http.StatusOK || !strings.Contains(taxRec.Body.String(), "quarantine_flag") || !strings.Contains(taxRec.Body.String(), "threat_indicator") {
		t.Fatalf("taxonomy=%d %s", taxRec.Code, taxRec.Body.String())
	}

	// Upsert rules for all 5 actions.
	for _, action := range secfinding.AllActions() {
		r := doJSONRequest(srv, http.MethodPost, "/api/v1/security/policy-rules", map[string]any{
			"category": "malware", "environment": "production", "min_severity": "HIGH", "action": action, "enabled": true,
		}, nil, cookie)
		if r.Code != http.StatusOK {
			t.Fatalf("upsert rule %s=%d %s", action, r.Code, r.Body.String())
		}
	}

	fakeSecret := "ghp_" + strings.Repeat("Z9y8", 8)
	evalRec := doJSONRequest(srv, http.MethodPost, "/api/v1/security/policy-rules/evaluate", map[string]any{
		"environment": "production",
		"findings": []map[string]any{{
			"ref_id": "m1", "category": "malware", "severity": "CRITICAL", "title": "Token " + fakeSecret,
		}},
	}, nil, cookie)
	if evalRec.Code != http.StatusOK {
		t.Fatalf("evaluate=%d %s", evalRec.Code, evalRec.Body.String())
	}
	if strings.Contains(evalRec.Body.String(), fakeSecret) {
		t.Fatalf("secret leaked in policy evaluate response: %s", evalRec.Body.String())
	}
	var eval secfinding.Evaluation
	if err := json.Unmarshal(evalRec.Body.Bytes(), &eval); err != nil {
		t.Fatal(err)
	}
	if !eval.FailGate || !eval.BlockInstall || eval.QuarantineCount != 1 {
		t.Fatalf("unexpected eval flags: %+v", eval)
	}

	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "q-" + uuid.NewString()[:8], Name: "q-app",
		Provider: "git", RepoFullName: "example/q-app", DefaultBranch: "main", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	qRec := doJSONRequest(srv, http.MethodPost, "/api/v1/security/quarantines", map[string]any{
		"project_id": proj.ID.String(), "finding_ref_type": "malware_finding", "finding_ref_id": "mal-1",
		"category": "malware", "subject": "dropper " + fakeSecret, "reason": "matched yara " + fakeSecret,
	}, nil, cookie)
	if qRec.Code != http.StatusCreated || strings.Contains(qRec.Body.String(), fakeSecret) {
		t.Fatalf("quarantine create=%d %s", qRec.Code, qRec.Body.String())
	}
	var qBody struct {
		Quarantine store.FindingQuarantineRecord `json:"quarantine"`
	}
	if err := json.Unmarshal(qRec.Body.Bytes(), &qBody); err != nil {
		t.Fatal(err)
	}
	relRec := doJSONRequest(srv, http.MethodPost, "/api/v1/security/quarantines/"+qBody.Quarantine.ID.String()+"/release", map[string]any{
		"release_reason": "false positive verified",
	}, nil, cookie)
	if relRec.Code != http.StatusOK || !strings.Contains(relRec.Body.String(), `"status":"released"`) {
		t.Fatalf("quarantine release=%d %s", relRec.Code, relRec.Body.String())
	}
}
