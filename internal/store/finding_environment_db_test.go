//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/deployments"
	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

// A finding's environments come from its project's deployments table rows:
// production/staging/development/unknown ranked production first. Projects with
// no deployments get an empty list and production=false. The environment filter
// matches findings whose project deploys to that environment, and the
// environment sort ranks production first.
func TestPortfolioFindingEnvironmentsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)

	// Four projects: prod, staging, development, and no deployments.
	type projFixture struct {
		name     string
		envs     []string // deployment environments to seed
		wantEnvs []string
		wantProd bool
	}
	fixtures := []projFixture{
		{"prod-repo", []string{"production", "staging"}, []string{"production", "staging"}, true},
		{"staging-repo", []string{"staging"}, []string{"staging"}, false},
		{"dev-repo", []string{"development"}, []string{"development"}, false},
		{"no-deploy-repo", nil, []string{}, false},
	}

	type projResult struct {
		id   uuid.UUID
		fixt projFixture
	}
	var projs []projResult
	for _, fx := range fixtures {
		repoName := "dvorinka/env-" + fx.name + "-" + uuid.NewString()[:6]
		proj, _, err := st.EnsureCIProject(ctx, orgID, "github", repoName, "https://github.com/"+repoName, "main")
		if err != nil {
			t.Fatalf("EnsureCIProject %s: %v", fx.name, err)
		}
		projs = append(projs, projResult{id: proj.ID, fixt: fx})

		// Seed one finding per project.
		purl := "pkg:npm/env-" + fx.name + "@1.0.0"
		pkgs := []ScanPackage{{
			Ecosystem: "npm", Name: "env-" + fx.name, Version: "1.0.0", PURL: purl,
			SourcePath: "package-lock.json", SourceType: "lockfile", DependencyGroups: []string{"runtime"},
		}}
		findings := []ScanFinding{{
			VulnerabilityID: "GHSA-env-" + fx.name + "-0000",
			Summary:         "env test " + fx.name, Severity: "HIGH", FixedVersions: []string{"1.0.1"},
			RangeEvaluation: evidence.RangeConfirmedSemver, PackagePURL: purl,
			PackageName: "env-" + fx.name, PackageVersion: "1.0.0", Ecosystem: "npm", SourcePath: "package-lock.json",
		}}
		sum := sha256.Sum256([]byte("env-" + fx.name + "-" + repoName))
		digest := hex.EncodeToString(sum[:])
		runID := uuid.New()
		if _, _, err := st.PersistCIIngestScan(ctx, CIIngestScanParams{
			OrgID: orgID, ProjectID: proj.ID, RequestedBy: userID,
			ScanRequestID: uuid.New(), ScanRunID: runID, ScanType: string(scancontract.ScanDependencyVulnerabilities),
			Target: scancontract.ScanTarget{Kind: scancontract.TargetFilesystemArchive, Reference: digest},
			Engine: scancontract.EngineSpec{Name: "parcelot-ci", Version: "0.1.0", ConfigSHA256: strings.Repeat("a", 64)},
			Isolation: scancontract.IsolationPolicy{
				NetworkPolicy: "none", CredentialMode: "none", ReadOnlyRootFilesystem: true, NoNewPrivileges: true,
				MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20, MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
			},
			InputDigest:    digest,
			IdempotencyKey: "env-" + fx.name + "-" + uuid.NewString(),
			NormalizedArtifact: scancontract.ArtifactRef{
				Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
				Key:    "orgs/" + orgID.String() + "/scan-runs/" + runID.String() + "/normalized/ci.json",
				SHA256: digest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
			},
			Evidence: ScanEvidenceInput{
				ScanType: string(scancontract.ScanDependencyVulnerabilities), Schema: evidence.NormalizedSchema,
				InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: digest,
				Packages: pkgs, Findings: findings,
			},
		}); err != nil {
			t.Fatalf("PersistCIIngestScan %s: %v", fx.name, err)
		}

		// Seed deployments for this project.
		if len(fx.envs) > 0 {
			var depRows []deployments.Deployment
			for i, env := range fx.envs {
				depRows = append(depRows, deployments.Deployment{
					SourcePath:      fmt.Sprintf("deploy/%s.yml", env),
					Workload:        fmt.Sprintf("compose/web-%d", i),
					Environment:     env,
					ImageReference:  "ghcr.io/acme/" + fx.name + ":latest",
					ImageRepository: "ghcr.io/acme/" + fx.name,
					ImageTag:        "latest",
				})
			}
			if err := st.ReplaceProjectDeployments(ctx, orgID, proj.ID, depRows); err != nil {
				t.Fatalf("ReplaceProjectDeployments %s: %v", fx.name, err)
			}
		}
	}

	// 1. Unfiltered: every finding carries its project's environments.
	rows, summary, total, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings: %v", err)
	}
	if total != len(fixtures) {
		t.Fatalf("total = %d, want %d", total, len(fixtures))
	}
	got := map[string]PortfolioFinding{}
	for _, r := range rows {
		got[r.PackageName] = r
	}
	for _, fx := range fixtures {
		name := "env-" + fx.name
		f, ok := got[name]
		if !ok {
			t.Errorf("missing finding for %s", name)
			continue
		}
		if len(f.Environments) != len(fx.wantEnvs) {
			t.Errorf("%s environments = %v, want %v", name, f.Environments, fx.wantEnvs)
			continue
		}
		for i, want := range fx.wantEnvs {
			if f.Environments[i] != want {
				t.Errorf("%s environments[%d] = %q, want %q", name, i, f.Environments[i], want)
			}
		}
		if f.Production != fx.wantProd {
			t.Errorf("%s production = %v, want %v", name, f.Production, fx.wantProd)
		}
	}

	// 2. Summary environment counts: production=1, staging=1 (staging-repo only,
	// prod-repo already counted as production), development=1, unknown=1.
	if summary.EnvironmentProduction != 1 || summary.EnvironmentStaging != 1 ||
		summary.EnvironmentDevelopment != 1 || summary.EnvironmentUnknown != 1 {
		t.Errorf("summary environments = prod:%d staging:%d dev:%d unknown:%d, want 1/1/1/1",
			summary.EnvironmentProduction, summary.EnvironmentStaging,
			summary.EnvironmentDevelopment, summary.EnvironmentUnknown)
	}

	// 3. Environment filter: production returns only the prod-repo finding.
	prodRows, prodSummary, prodTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Environment: "production", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings environment=production: %v", err)
	}
	if prodTotal != 1 || len(prodRows) != 1 || prodRows[0].PackageName != "env-prod-repo" {
		t.Fatalf("production filter: total=%d rows=%v", prodTotal, prodRows)
	}
	if !prodRows[0].Production {
		t.Errorf("production filter row production=%v, want true", prodRows[0].Production)
	}
	if prodSummary.EnvironmentProduction != 1 || prodSummary.Total != 1 {
		t.Errorf("production filter summary = %+v", prodSummary)
	}

	// 4. Environment filter: unknown returns the no-deploy-repo finding
	// (empty environments array matches the unknown bucket).
	unkRows, _, unkTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Environment: "unknown", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings environment=unknown: %v", err)
	}
	if unkTotal != 1 || len(unkRows) != 1 || unkRows[0].PackageName != "env-no-deploy-repo" {
		t.Fatalf("unknown filter: total=%d rows=%v, want 1 (env-no-deploy-repo)", unkTotal, unkRows)
	}
	if unkRows[0].Production || len(unkRows[0].Environments) != 0 {
		t.Errorf("unknown filter row: prod=%v envs=%v, want false/[]",
			unkRows[0].Production, unkRows[0].Environments)
	}

	// 4b. Environment filter: staging returns both prod-repo and staging-repo.
	_, _, stgTotal, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Environment: "staging", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings environment=staging: %v", err)
	}
	if stgTotal != 2 {
		t.Fatalf("staging filter: total=%d, want 2 (prod-repo + staging-repo)", stgTotal)
	}

	// 5. Environment sort: production first, then staging, development, unknown.
	sortedRows, _, _, err := st.PortfolioFindings(ctx, orgID, PortfolioFindingsFilter{Sort: "environment", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioFindings sort=environment: %v", err)
	}
	if len(sortedRows) != len(fixtures) {
		t.Fatalf("environment sort returned %d rows, want %d", len(sortedRows), len(fixtures))
	}
	// First row must be the production project.
	if sortedRows[0].PackageName != "env-prod-repo" || !sortedRows[0].Production {
		t.Errorf("environment sort first row = %s (prod=%v), want env-prod-repo (prod=true)",
			sortedRows[0].PackageName, sortedRows[0].Production)
	}
	// Last row must be the no-deployment project.
	last := sortedRows[len(sortedRows)-1]
	if last.Production || len(last.Environments) != 0 {
		t.Errorf("environment sort last row = %s (envs=%v), want no-deploy-repo with empty envs",
			last.PackageName, last.Environments)
	}

	// 6. PortfolioPackages carries environments too.
	pkgGroups, pkgSummary, _, err := st.PortfolioPackages(ctx, orgID, PortfolioFindingsFilter{Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioPackages: %v", err)
	}
	if len(pkgGroups) != len(fixtures) {
		t.Fatalf("package groups = %d, want %d", len(pkgGroups), len(fixtures))
	}
	pkgGot := map[string]PortfolioPackageGroup{}
	for _, g := range pkgGroups {
		pkgGot[g.PackageName] = g
	}
	for _, fx := range fixtures {
		name := "env-" + fx.name
		g, ok := pkgGot[name]
		if !ok {
			t.Errorf("missing package group for %s", name)
			continue
		}
		if len(g.Environments) != len(fx.wantEnvs) {
			t.Errorf("pkg %s environments = %v, want %v", name, g.Environments, fx.wantEnvs)
		}
		if g.Production != fx.wantProd {
			t.Errorf("pkg %s production = %v, want %v", name, g.Production, fx.wantProd)
		}
	}
	if pkgSummary.EnvironmentProduction != 1 || pkgSummary.EnvironmentUnknown != 1 {
		t.Errorf("pkg summary environments = prod:%d unknown:%d, want 1/1",
			pkgSummary.EnvironmentProduction, pkgSummary.EnvironmentUnknown)
	}

	// 7. PortfolioPackages environment filter.
	prodPkgs, _, prodPkgTotal, err := st.PortfolioPackages(ctx, orgID, PortfolioFindingsFilter{Environment: "production", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioPackages environment=production: %v", err)
	}
	if prodPkgTotal != 1 || len(prodPkgs) != 1 || prodPkgs[0].PackageName != "env-prod-repo" {
		t.Fatalf("package production filter: total=%d groups=%v", prodPkgTotal, prodPkgs)
	}

	// 8. PortfolioPackages environment sort: production first.
	sortedPkgs, _, _, err := st.PortfolioPackages(ctx, orgID, PortfolioFindingsFilter{Sort: "environment", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioPackages sort=environment: %v", err)
	}
	if len(sortedPkgs) > 0 && (sortedPkgs[0].PackageName != "env-prod-repo" || !sortedPkgs[0].Production) {
		t.Errorf("package environment sort first = %s (prod=%v), want env-prod-repo (prod=true)",
			sortedPkgs[0].PackageName, sortedPkgs[0].Production)
	}

	// 9. PortfolioAdvisories supports environment filter and sort.
	advRows, _, advTotal, err := st.PortfolioAdvisories(ctx, orgID, PortfolioFindingsFilter{Environment: "production", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioAdvisories environment=production: %v", err)
	}
	if advTotal != 1 || len(advRows) != 1 {
		t.Fatalf("advisory production filter: total=%d rows=%d, want 1/1", advTotal, len(advRows))
	}
	sortedAdv, _, _, err := st.PortfolioAdvisories(ctx, orgID, PortfolioFindingsFilter{Sort: "environment", Limit: 100})
	if err != nil {
		t.Fatalf("PortfolioAdvisories sort=environment: %v", err)
	}
	if len(sortedAdv) != len(fixtures) {
		t.Fatalf("advisory environment sort returned %d rows, want %d", len(sortedAdv), len(fixtures))
	}
}
