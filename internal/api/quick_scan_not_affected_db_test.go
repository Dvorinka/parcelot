//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestQuickScanNotAffectedRangeIsEvidenceNotActiveFindingDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	secretKey := []byte("01234567890123456789012345678901")
	cipher, err := secrets.New(secretKey)
	if err != nil {
		t.Fatal(err)
	}

	mockOSV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct{ PURL string } `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if strings.Contains(q.Package.PURL, "example.com/mod") {
					results[i] = map[string]any{
						"vulns": []map[string]string{{"id": "GHSA-fjhj-hvgg-j937"}, {"id": "GHSA-active-1"}},
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-fjhj-hvgg-j937":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-fjhj-hvgg-j937",
				"summary":           "Retired base module range",
				"database_specific": map[string]string{"severity": "MEDIUM"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "example.com/mod", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "1.0.0-RC1"}}}},
					"database_specific": map[string]string{
						"last_known_affected_version_range": "< 1.3.0",
					},
				}},
			})
		case "/v1/vulns/GHSA-active-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-active-1",
				"summary":           "Active range",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "example.com/mod", "ecosystem": "Go"},
					"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.0.0"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOSV.Close()

	project, err := st.UpsertProject(ctx, store.Project{
		OrgID: owner.OrgID, Slug: "not-affected-" + uuid.NewString()[:8], Name: "not-affected",
		Provider: "github", RepoFullName: "acme/not-affected", RepoURL: "https://github.com/acme/not-affected",
		DefaultBranch: "main", Private: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	seedAPIDependencySnapshot(t, st, ctx, owner.OrgID, project.ID, "go.mod", "golang", "example.com/mod", "v1.48.0", "pkg:golang/example.com/mod@v1.48.0")

	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{
		Env: "development", SecretKey: secretKey, SessionTTL: time.Hour,
		PublicBaseURL: "https://parcelot.example", OSVBaseURL: mockOSV.URL,
	}, st, cipher, zap.NewNop(), artStore)
	if err := srv.performProjectQuickScan(ctx, owner.OrgID, project.ID, owner.ID, uuid.Nil); err != nil {
		t.Fatalf("performProjectQuickScan: %v", err)
	}
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	type findingsResponse struct {
		Findings []store.PortfolioFinding       `json:"findings"`
		Summary  store.PortfolioFindingsSummary `json:"summary"`
		Page     struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	getFindings := func(query string) findingsResponse {
		t.Helper()
		rec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings?project_id="+project.ID.String()+query, nil, nil, cookie)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /findings%s = %d: %s", query, rec.Code, rec.Body.String())
		}
		var resp findingsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode findings: %v", err)
		}
		return resp
	}

	active := getFindings("")
	if active.Page.Total != 1 || len(active.Findings) != 1 || active.Summary.Total != 1 ||
		active.Summary.High != 1 || active.Summary.Medium != 0 || active.Summary.NotAffected != 1 {
		t.Fatalf("default project findings summary = %+v page=%+v findings=%+v, want 1 active HIGH and 1 not affected", active.Summary, active.Page, active.Findings)
	}
	if active.Findings[0].VulnerabilityID != "GHSA-active-1" || !active.Findings[0].Active {
		t.Fatalf("unexpected active finding: %+v", active.Findings[0])
	}

	all := getFindings("&include_suppressed=true")
	if all.Page.Total != 2 || len(all.Findings) != 2 || all.Summary.Total != 2 || all.Summary.NotAffected != 1 {
		t.Fatalf("include_suppressed summary = %+v page=%+v findings=%+v", all.Summary, all.Page, all.Findings)
	}
	byID := map[string]store.PortfolioFinding{}
	for _, f := range all.Findings {
		byID[f.VulnerabilityID] = f
	}
	rangeRow := byID["GHSA-fjhj-hvgg-j937"]
	if rangeRow.Active || rangeRow.RangeEvaluation != evidence.RangeNotAffectedSemver || rangeRow.Severity != "MEDIUM" {
		t.Fatalf("not-affected finding evidence missing or marked active: %+v", rangeRow)
	}
	if !byID["GHSA-active-1"].Active {
		t.Fatalf("active finding marked inactive: %+v", byID["GHSA-active-1"])
	}
	rangeFiltered := getFindings("&include_suppressed=true&range_evaluation=" + evidence.RangeNotAffectedSemver)
	if rangeFiltered.Page.Total != 1 || len(rangeFiltered.Findings) != 1 || rangeFiltered.Findings[0].VulnerabilityID != "GHSA-fjhj-hvgg-j937" {
		t.Fatalf("range_evaluation filter = page %+v findings %+v", rangeFiltered.Page, rangeFiltered.Findings)
	}

	// Raw project evidence remains complete and carries the range verdict.
	rawRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+project.ID.String()+"/findings", nil, nil, cookie)
	if rawRec.Code != http.StatusOK {
		t.Fatalf("GET project findings = %d: %s", rawRec.Code, rawRec.Body.String())
	}
	var rawResp struct {
		Findings []store.ScanFinding `json:"findings"`
		Page     struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	if err := json.Unmarshal(rawRec.Body.Bytes(), &rawResp); err != nil {
		t.Fatalf("decode raw findings: %v", err)
	}
	if rawResp.Page.Total != 2 || len(rawResp.Findings) != 2 {
		t.Fatalf("raw project evidence total=%d len=%d, want 2", rawResp.Page.Total, len(rawResp.Findings))
	}
	foundRange := false
	for _, f := range rawResp.Findings {
		if f.VulnerabilityID == "GHSA-fjhj-hvgg-j937" && f.RangeEvaluation == evidence.RangeNotAffectedSemver {
			foundRange = true
		}
	}
	if !foundRange {
		t.Fatalf("raw project evidence lost range_evaluation: %+v", rawResp.Findings)
	}

	// Assessment interaction: not_affected/fixed assessments suppress active
	// counts; affected keeps the finding active; expired assessments do not.
	assessmentBody := map[string]any{
		"vulnerability_id": "GHSA-active-1",
		"package_purl":     "pkg:golang/example.com/mod@v1.48.0",
		"source_path":      "go.mod",
		"state":            "not_affected",
		"justification":    "component_not_present",
	}
	assessRec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/finding-assessments", assessmentBody, nil, cookie)
	if assessRec.Code != http.StatusOK {
		t.Fatalf("PUT assessment = %d: %s", assessRec.Code, assessRec.Body.String())
	}
	suppressed := getFindings("")
	if suppressed.Summary.Total != 0 || suppressed.Summary.High != 0 || suppressed.Summary.NotAffected != 2 || len(suppressed.Findings) != 0 {
		t.Fatalf("after not_affected assessment summary = %+v findings=%+v", suppressed.Summary, suppressed.Findings)
	}
	withSuppressed := getFindings("&include_suppressed=true")
	for _, f := range withSuppressed.Findings {
		if f.Active || f.AssessmentState == "" && f.VulnerabilityID == "GHSA-active-1" {
			t.Fatalf("assessed finding not passed through: %+v", f)
		}
	}

	assessmentBody["state"] = "affected"
	assessmentBody["justification"] = ""
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/finding-assessments", assessmentBody, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("PUT affected assessment = %d: %s", rec.Code, rec.Body.String())
	}
	restored := getFindings("")
	if restored.Summary.Total != 1 || restored.Summary.High != 1 || restored.Summary.NotAffected != 1 || len(restored.Findings) != 1 {
		t.Fatalf("after affected assessment summary = %+v findings=%+v", restored.Summary, restored.Findings)
	}

	assessmentBody["state"] = "fixed"
	if rec := doJSONRequest(srv, http.MethodPut, "/api/v1/projects/"+project.ID.String()+"/finding-assessments", assessmentBody, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("PUT fixed assessment = %d: %s", rec.Code, rec.Body.String())
	}
	fixed := getFindings("")
	if fixed.Summary.Total != 0 || fixed.Summary.NotAffected != 2 || len(fixed.Findings) != 0 {
		t.Fatalf("after fixed assessment summary = %+v findings=%+v", fixed.Summary, fixed.Findings)
	}

	assessedOnly := getFindings("&include_suppressed=true&assessment_state=fixed")
	if assessedOnly.Page.Total != 1 || len(assessedOnly.Findings) != 1 || assessedOnly.Findings[0].AssessmentState != "fixed" {
		t.Fatalf("assessment_state filter = page %+v findings %+v", assessedOnly.Page, assessedOnly.Findings)
	}
}
