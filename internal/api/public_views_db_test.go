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
	"github.com/dvorinka/parcelot/internal/store"
)

func TestPublicViewsShareScopesGateLinksAndRedactionDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-public-views-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	suffix := uuid.NewString()[:8]
	login := "acme-" + suffix
	var connectionID uuid.UUID
	if err := st.Pool().QueryRow(ctx, `
		INSERT INTO connections (org_id, provider, status, installation_id, account_login, account_type, repository_selection)
		VALUES ($1,'github','connected',$2,$3,'Organization','all') RETURNING id`,
		owner.OrgID, time.Now().UnixNano()%1_000_000_000, login).Scan(&connectionID); err != nil {
		t.Fatalf("insert connection: %v", err)
	}
	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, ConnectionID: &connectionID, Slug: "pub-" + suffix, Name: "shared",
		Provider: "github", RepoFullName: login + "/shared", RepoURL: "https://github.com/" + login + "/shared",
		DefaultBranch: "main", Private: false, Status: "active",
	})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	violations, _ := json.Marshal([]map[string]any{{
		"kind": "severity_threshold", "level": "violation", "detail": "finding CVE-2026-9999 in secret-pkg",
		"package": "secret-pkg", "vuln_id": "CVE-2026-9999",
	}})
	passEval, err := st.RecordPolicyEvaluation(ctx, store.PolicyEvaluation{
		OrgID: owner.OrgID, ProjectID: project.ID, CommitSHA: strings.Repeat("aa", 20),
		PolicyRevision: 3, Verdict: "pass", Violations: json.RawMessage(`[]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	failEval, err := st.RecordPolicyEvaluation(ctx, store.PolicyEvaluation{
		OrgID: owner.OrgID, ProjectID: project.ID, CommitSHA: strings.Repeat("bb", 20),
		PolicyRevision: 3, Verdict: "fail", ViolationCount: 1, Violations: violations,
	})
	if err != nil {
		t.Fatal(err)
	}
	failEval, err = st.UpdatePolicyEvaluationPR(ctx, owner.OrgID, failEval.ID, store.PolicyEvaluationPR{
		Number: 42, URL: "https://github.com/" + login + "/shared/pull/42", Title: "Fix dependency issue",
		State: "open", Author: "octocat", BaseRef: "main", HeadRef: "fix-deps",
	})
	if err != nil {
		t.Fatal(err)
	}
	if failEval.PRNumber != 42 || failEval.PRURL == "" || failEval.PRMetadataAt == nil {
		t.Fatalf("PR metadata not persisted: %+v", failEval)
	}
	if got, err := st.PolicyEvaluationForGate(ctx, owner.OrgID, project.ID, strings.ToUpper(failEval.CommitSHA)); err != nil || got.ID != failEval.ID || got.PRNumber != 42 {
		t.Fatalf("PolicyEvaluationForGate = %+v, %v", got, err)
	}

	cfg := &config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "https://parcelot.example"}
	srv := New(cfg, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Nothing is public until explicitly enabled.
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("gate public before enabling = %d, want 404", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/views/not-a-view", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown public view = %d, want 404", rec.Code)
	}
	// Authenticated gate page returns full evidence for org members.
	authRec := doJSONRequest(srv, http.MethodGet, "/api/v1/gates/"+failEval.ID.String(), nil, nil, cookie)
	if authRec.Code != http.StatusOK {
		t.Fatalf("authenticated gate = %d: %s", authRec.Code, authRec.Body.String())
	}
	var authPayload publicGatePayload
	if err := json.Unmarshal(authRec.Body.Bytes(), &authPayload); err != nil {
		t.Fatal(err)
	}
	var authViolations []map[string]any
	if err := json.Unmarshal(authPayload.Gate.Violations, &authViolations); err != nil {
		t.Fatal(err)
	}
	if authPayload.Gate.EvidenceRedacted || len(authViolations) != 1 || authPayload.Gate.PR == nil || authPayload.Gate.PR.Number != 42 {
		t.Fatalf("authenticated gate payload wrong: %+v", authPayload.Gate)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/gates/"+failEval.ID.String(), nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /gates = %d, want 401", rec.Code)
	}

	// Validation failures.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/public-views", map[string]any{
		"scope": "repository", "repo_full_name": "nobody/missing", "enabled": true,
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown repository view = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/public-views", map[string]any{
		"scope": "project", "project_id": project.ID.String(), "enabled": true, "sections": []string{"bogus"},
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid sections = %d", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/public-views", map[string]any{
		"scope": "project", "project_id": project.ID.String(), "enabled": true, "sections": []string{},
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty sections = %d", rec.Code)
	}

	// Create a disabled project view, confirm disabled -> 404, then enable and customize.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/public-views", map[string]any{
		"scope": "project", "project_id": project.ID.String(), "enabled": false,
		"title": "Share title", "subtitle": "Share subtitle",
		"sections": []string{"verdict", "pull_request", "evidence", "repository", "history"},
	}, nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create public view = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		View publicViewAdmin `json:"view"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	viewID := created.View.ID
	publicID := created.View.PublicID
	if created.View.Enabled || len(publicID) < 16 || !strings.HasSuffix(created.View.PublicURL, "/public/"+publicID) {
		t.Fatalf("created view wrong: %+v", created.View)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/views/"+publicID, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled public view = %d, want 404", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/public-views/"+viewID.String(), map[string]any{
		"enabled": true, "expires_at": "not-a-date",
	}, nil, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid expiry = %d", rec.Code)
	}
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/public-views/"+viewID.String(), map[string]any{
		"enabled": true,
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable public view = %d: %s", rec.Code, rec.Body.String())
	}
	// Public view payload: history + PR ref + confidential evidence redaction.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/public/views/"+publicID, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("public view = %d: %s", rec.Code, rec.Body.String())
	}
	var pub publicViewPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &pub); err != nil {
		t.Fatal(err)
	}
	if pub.View.Title != "Share title" || pub.Summary.Projects != 1 || pub.Summary.Gates != 2 || pub.Summary.Passing != 1 || pub.Summary.Failing != 1 {
		t.Fatalf("public view summary wrong: view=%+v summary=%+v", pub.View, pub.Summary)
	}
	if len(pub.Projects) != 1 || len(pub.Projects[0].Gates) != 2 || pub.Projects[0].LatestGate == nil || pub.Projects[0].LatestGate.ID != failEval.ID {
		t.Fatalf("public view gates wrong: %+v", pub.Projects)
	}
	latest := pub.Projects[0].LatestGate
	if !latest.EvidenceRedacted || latest.EvidenceReason != "confidential" || strings.TrimSpace(string(latest.Violations)) != "[]" {
		t.Fatalf("confidential evidence not redacted: %+v", latest)
	}
	if latest.PR == nil || latest.PR.Number != 42 || latest.PR.Title != "Fix dependency issue" {
		t.Fatalf("public gate PR metadata missing: %+v", latest.PR)
	}
	// Public gate endpoint resolves the specific evaluation and links its project.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("public gate = %d: %s", rec.Code, rec.Body.String())
	}
	var gatePayload publicGatePayload
	if err := json.Unmarshal(rec.Body.Bytes(), &gatePayload); err != nil {
		t.Fatal(err)
	}
	if gatePayload.Gate.ID != failEval.ID || gatePayload.Gate.PR == nil || gatePayload.Gate.PR.Number != 42 || !gatePayload.Gate.EvidenceRedacted || gatePayload.Project.RepoFullName != login+"/shared" {
		t.Fatalf("public gate payload wrong: %+v", gatePayload)
	}
	if strings.Contains(rec.Body.String(), "CVE-2026-9999") || strings.Contains(rec.Body.String(), "secret-pkg") {
		t.Fatalf("public gate leaked confidential evidence: %s", rec.Body.String())
	}
	// Evidence section hidden gives section_hidden reason and still no detail.
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/public-views/"+viewID.String(), map[string]any{
		"sections": []string{"verdict", "pull_request", "repository", "history"},
	}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("update sections = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &gatePayload); err != nil {
		t.Fatal(err)
	}
	if gatePayload.Gate.EvidenceReason != "section_hidden" || !gatePayload.Gate.EvidenceRedacted {
		t.Fatalf("hidden evidence reason wrong: %+v", gatePayload.Gate)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+passEval.ID.String(), nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("public pass gate = %d", rec.Code)
	}

	// Expiry revokes public access without deleting the view.
	if _, err := st.Pool().Exec(ctx, `UPDATE public_views SET expires_at=now()-interval '1 minute' WHERE id=$1`, viewID); err != nil {
		t.Fatal(err)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expired public gate = %d, want 404", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/views/"+publicID, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expired public view = %d, want 404", rec.Code)
	}
	if _, err := st.Pool().Exec(ctx, `UPDATE public_views SET expires_at=NULL WHERE id=$1`, viewID); err != nil {
		t.Fatal(err)
	}

	// Repository and GitHub account views cover the project; disable project view to prove it.
	rec = doJSONRequest(srv, http.MethodPut, "/api/v1/public-views/"+viewID.String(), map[string]any{"enabled": false}, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable project view = %d", rec.Code)
	}
	repoRec := doJSONRequest(srv, http.MethodPost, "/api/v1/public-views", map[string]any{
		"scope": "repository", "repo_full_name": login + "/shared", "enabled": true,
	}, nil, cookie)
	if repoRec.Code != http.StatusCreated {
		t.Fatalf("create repository view = %d: %s", repoRec.Code, repoRec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("gate covered by repository view = %d: %s", rec.Code, rec.Body.String())
	}
	// Disable repository view, then GitHub account view covers it.
	var repoView publicViewAdmin
	_ = json.Unmarshal(repoRec.Body.Bytes(), &struct {
		View *publicViewAdmin `json:"view"`
	}{View: &repoView})
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/public-views/"+repoView.ID.String(), map[string]any{"enabled": false}, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("disable repository view = %d", rec.Code)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("gate after disabling scopes = %d, want 404", rec.Code)
	}
	unlinked, uerr := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "unlinked-" + suffix, Name: "unlinked",
		Provider: "github", RepoFullName: "other-" + suffix + "/unlinked", DefaultBranch: "main", Status: "active",
	})
	if uerr != nil {
		t.Fatal(uerr)
	}
	unlinkedEval, uerr := st.RecordPolicyEvaluation(ctx, store.PolicyEvaluation{
		OrgID: owner.OrgID, ProjectID: unlinked.ID, CommitSHA: strings.Repeat("cc", 20), PolicyRevision: 1, Verdict: "pass",
	})
	if uerr != nil {
		t.Fatal(uerr)
	}
	_ = unlinked
	acctRec := doJSONRequest(srv, http.MethodPost, "/api/v1/public-views", map[string]any{
		"scope": "github_account", "account_login": login, "enabled": true,
	}, nil, cookie)
	if acctRec.Code != http.StatusCreated {
		t.Fatalf("create github account view = %d: %s", acctRec.Code, acctRec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+failEval.ID.String(), nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("gate covered by github account view = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/public/gates/"+unlinkedEval.ID.String(), nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unlinked project exposed by github account view = %d, want 404", rec.Code)
	}
	// List and delete admin API.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/public-views", nil, nil, cookie)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list public views = %d", listRec.Code)
	}
	var listed struct {
		Views []publicViewAdmin `json:"views"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Views) != 3 {
		t.Fatalf("listed views = %d, want 3", len(listed.Views))
	}
	if rec := doJSONRequest(srv, http.MethodDelete, "/api/v1/public-views/"+viewID.String(), nil, nil, cookie); rec.Code != http.StatusNoContent {
		t.Fatalf("delete public view = %d", rec.Code)
	}
}
