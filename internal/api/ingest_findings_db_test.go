//go:build dbtest

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/artifacts"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/ingest"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
	"github.com/dvorinka/parcelot/internal/store"
)

const apiSARIFFixture = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS","version":"1.95.0","rules":[{"id":"go.test.rule","shortDescription":{"text":"Unsafe exec"}}]}},"results":[{"ruleId":"go.test.rule","level":"warning","message":{"text":"exec input reaches shell"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"cmd/main.go"},"region":{"startLine":10,"endLine":12}}}]}]}]}`

func seedIngestFindingEvidence(t *testing.T, st *store.Store, user store.User, project store.Project) {
	t.Helper()
	ctx := t.Context()
	sum := sha256.Sum256([]byte("ingest-vex-" + project.ID.String()))
	digest := hex.EncodeToString(sum[:])
	runID := uuid.New()
	if _, _, err := st.PersistCIIngestScan(ctx, store.CIIngestScanParams{
		OrgID: user.OrgID, ProjectID: project.ID, RequestedBy: user.ID,
		ScanRequestID: uuid.New(), ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
		Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
		Engine: scancontract.EngineSpec{Name: "parcelot-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			DisposableWorkspace: true, NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
			MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest:    digest,
		IdempotencyKey: "ingest-vex-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + user.OrgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
			SHA256: digest, SizeBytes: 128, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: store.ScanEvidenceInput{
			ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
			Packages: []store.ScanPackage{{Ecosystem: "npm", Name: "example", Version: "1.0.0", PURL: "pkg:npm/example@1.0.0", SourcePath: "package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"runtime"}}},
			Findings: []store.ScanFinding{{VulnerabilityID: "CVE-2026-9001", Summary: "Fixture", Severity: "HIGH", RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: "pkg:npm/example@1.0.0", PackageName: "example", PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json"}},
		},
	}); err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}
}

func TestGenericIngestionAPISARIFVexAndInvalidInputsDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-ingest-dbtest-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	artStore, err := artifacts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), artStore)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	project := seedUpdateProjectWithSnapshot(t, st, user, "ingest-api", false)
	t.Cleanup(func() {
		bg := ctx
		_, _ = st.Pool().Exec(bg, `DELETE FROM scan_runs WHERE org_id=$1`, user.OrgID)
	})

	// SARIF 2.1.0 import preserves raw/normalized artifacts and lands findings.
	rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/sarif", json.RawMessage(apiSARIFFixture), nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST imports/sarif = %d: %s", rec.Code, rec.Body.String())
	}
	var imported struct {
		ScanRequest store.ScanRequest       `json:"scan_request"`
		Findings    []store.IngestedFinding `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}
	if imported.ScanRequest.ScanType != string(scancontract.ScanSARIF) || len(imported.Findings) != 1 {
		t.Fatalf("imported = %+v", imported)
	}
	f := imported.Findings[0]
	if f.RuleID != "go.test.rule" || f.SourcePath != "cmd/main.go" || f.StartLine != 10 || f.EndLine != 12 ||
		f.Severity != "MEDIUM" || f.EngineName != "Semgrep OSS" || f.ScanRequestID != imported.ScanRequest.ID || len(f.DedupeKey) != 64 {
		t.Fatalf("ingested finding = %+v", f)
	}
	if f.Evidence["message"] != "exec input reaches shell" {
		t.Fatalf("evidence = %#v", f.Evidence)
	}
	rawArtifacts, err := st.ScanArtifacts(ctx, user.OrgID, imported.ScanRequest.ID)
	if err != nil || len(rawArtifacts) != 2 {
		t.Fatalf("scan artifacts = %+v err=%v, want raw + normalized", rawArtifacts, err)
	}
	// Duplicate import is a conflict; invalid SARIF fails explicitly.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/sarif", json.RawMessage(apiSARIFFixture), nil, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate SARIF import = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/sarif", json.RawMessage(`{"version":"1.0.0"}`), nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "invalid_sarif" {
		t.Fatalf("invalid SARIF = %d body=%s", rec.Code, rec.Body.String())
	}
	// List with scan link and source filter.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+project.ID.String()+"/ingested-findings?scan_request_id="+imported.ScanRequest.ID.String()+"&source_format=sarif", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ingested-findings = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Findings []store.IngestedFinding `json:"findings"`
		Page     struct {
			Total int `json:"total"`
		} `json:"page"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Page.Total != 1 || len(page.Findings) != 1 || page.Findings[0].ScanRequestID != imported.ScanRequest.ID {
		t.Fatalf("ingested page = %+v", page)
	}

	// One SARIF export may contain independent drivers and unrelated findings at the same location.
	multi, err := os.ReadFile("../ingest/testdata/multi-engine.sarif")
	if err != nil {
		t.Fatal(err)
	}
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/sarif", json.RawMessage(multi), nil, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("multi-engine import: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"Semgrep OSS": "1.95.0", "Gitleaks": "8.22.0", "Checkov": "3.2.0", "ZAP": "2.15.0", "Trivy": "0.59.0", "Grype": "0.87.0"}
	for _, row := range imported.Findings {
		if version, ok := want[row.EngineName]; !ok || version != row.EngineVersion {
			t.Fatalf("incorrect driver %q %q", row.EngineName, row.EngineVersion)
		}
		delete(want, row.EngineName)
	}
	if len(want) != 0 {
		t.Fatalf("missing engines: %v", want)
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+project.ID.String()+"/ingested-findings?scan_request_id="+imported.ScanRequest.ID.String(), nil, nil, cookie)
	var groups struct {
		Correlations []ingest.CorrelationGroup `json:"correlations"`
		Summary      map[string]int            `json:"correlation_summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &groups); err != nil || len(groups.Correlations) != 5 || groups.Summary["groups"] != 5 || groups.Summary["single"] != 4 || groups.Summary["unanimous"] != 1 {
		t.Fatalf("unexpected multi-engine groups: %v %+v", err, groups)
	}

	for _, group := range groups.Correlations {
		if group.Agreement == "unanimous" && (group.ImageDigest != "sha256:"+strings.Repeat("1", 64) || group.PackagePURL != "pkg:golang/example.org/lib@v1.0.0" || group.VulnerabilityID != "CVE-2026-12345") {
			t.Fatalf("image advisory not linked: %+v", group)
		}
		for _, evidence := range group.Evidence {
			if evidence.ScanRequestID != imported.ScanRequest.ID.String() {
				t.Fatal("missing scan request link")
			}
		}
	}

	// Generic finding JSON import.
	generic := `{"schema":"parcelot.findings.v1","engine":{"name":"fixture-sast","version":"1.0.0"},"findings":[{"rule_id":"RULE-9","title":"Fixture issue","severity":"high","message":"detail","source_path":"src/a.go","start_line":3}]}`
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/findings", json.RawMessage(generic), nil, cookie)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"rule_id":"RULE-9"`) {
		t.Fatalf("generic import = %d: %s", rec.Code, rec.Body.String())
	}

	// CSAF 2.0 import.
	csaf := `{"document":{"csaf_version":"2.0","title":"Advisory","publisher":{"name":"Parcelot"}},"product_tree":{"branches":[{"category":"product_name","name":"p","product":{"product_id":"P1","name":"p","product_identification_helper":{"purl":"pkg:npm/example@1.0.0"}}}]},"vulnerabilities":[{"cve":"CVE-2026-9001","title":"Fixture","product_status":{"known_affected":["P1"]}}]}`
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/csaf", json.RawMessage(csaf), nil, cookie)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"source_format":"csaf"`) {
		t.Fatalf("CSAF import = %d: %s", rec.Code, rec.Body.String())
	}

	// OpenVEX import maps to governed assessment for recorded finding evidence.
	seedIngestFindingEvidence(t, st, user, project)
	vex := `{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-9001"},"products":[{"subcomponents":[{"@id":"pkg:npm/example@1.0.0","identifiers":{"purl":"pkg:npm/example@1.0.0","source_path":"package-lock.json"}}]}],"status":"not_affected","justification":"vulnerable_code_not_present","status_notes":"fixture"}]}`
	rec = doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/vex", json.RawMessage(vex), nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"not_affected"`) {
		t.Fatalf("VEX import = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+project.ID.String()+"/finding-assessments", nil, nil, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vulnerable_code_not_present") {
		t.Fatalf("assessments after VEX import = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+project.ID.String()+"/imports/vex", json.RawMessage(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-4040"},"products":[{"subcomponents":[{"identifiers":{"purl":"pkg:npm/missing@1.0.0"}}]}],"status":"affected"}]}`), nil, cookie); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "unresolved_vex_target" {
		t.Fatalf("unresolved VEX = %d body=%s", rec.Code, rec.Body.String())
	}
}
