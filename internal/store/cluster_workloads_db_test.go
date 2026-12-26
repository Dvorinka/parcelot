//go:build dbtest

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/parcelot/internal/scancontract"
	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func TestParseClusterWorkloadImage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name, ref, explicitDigest, explicitTag string
		repo, tag, digest                      string
		wantErr                                bool
	}{
		{name: "registry host and tag", ref: "ghcr.io/acme/web:1.2.3", repo: "ghcr.io/acme/web", tag: "1.2.3"},
		{name: "port and digest", ref: "registry.example.com:5000/team/app@" + digest, repo: "registry.example.com:5000/team/app", digest: digest},
		{name: "digest and tag", ref: "ghcr.io/acme/web:latest@" + digest, repo: "ghcr.io/acme/web", tag: "latest", digest: digest},
		{name: "explicit fields", ref: "ghcr.io/acme/web", explicitDigest: digest, explicitTag: "v1", repo: "ghcr.io/acme/web", tag: "v1", digest: digest},
		{name: "single segment", ref: "nginx:1.25", repo: "nginx", tag: "1.25"},
		{name: "missing repo", ref: ":latest", wantErr: true},
		{name: "bad digest", ref: "ghcr.io/acme/web@sha256:bad", wantErr: true},
		{name: "tag conflict", ref: "ghcr.io/acme/web:1.0", explicitTag: "2.0", wantErr: true},
		{name: "digest conflict", ref: "ghcr.io/acme/web@sha256:" + strings.Repeat("b", 64), explicitDigest: digest, wantErr: true},
		{name: "whitespace", ref: "ghcr.io/acme/web :1.0", wantErr: true},
		{name: "empty", ref: " ", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo, tag, dig, err := ParseClusterWorkloadImage(tc.ref, tc.explicitDigest, tc.explicitTag)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got repo=%q tag=%q digest=%q", repo, tag, dig)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if repo != tc.repo || tag != tc.tag || dig != tc.digest {
				t.Fatalf("got (%q,%q,%q), want (%q,%q,%q)", repo, tag, dig, tc.repo, tc.tag, tc.digest)
			}
		})
	}
}

func TestClusterWorkloadSyncUpsertPruneAndIsolationDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	otherOrgID, _ := newDBTestOrgAndUser(t, st, ctx)
	digestA := "sha256:" + strings.Repeat("a", 64)
	digestB := "sha256:" + strings.Repeat("b", 64)
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)

	res, err := st.SyncClusterWorkloads(ctx, orgID, "prod-us", "agent", true, []ClusterWorkloadInput{
		{Namespace: "default", Workload: "web", Kind: "Deployment", ImageReference: "ghcr.io/acme/web:1.0", Repository: "ghcr.io/acme/web", Tag: "1.0", Environment: "production", Node: "n1", Source: "agent", ObservedAt: t0},
		{Namespace: "default", Workload: "worker", Kind: "Deployment", ImageReference: "ghcr.io/acme/worker:1.0@" + digestA, Repository: "ghcr.io/acme/worker", Tag: "1.0", Digest: digestA, Environment: "staging", Node: "n2", Source: "agent", ObservedAt: t0},
	})
	if err != nil {
		t.Fatalf("SyncClusterWorkloads: %v", err)
	}
	if res.SyncedCount != 2 || res.PrunedCount != 0 || len(res.Workloads) != 2 {
		t.Fatalf("first sync = %+v", res)
	}
	webID := res.Workloads[0].ID
	tooMany := make([]ClusterWorkloadInput, MaxClusterWorkloads+1)
	if _, err := st.SyncClusterWorkloads(ctx, orgID, "prod-us", "agent", true, tooMany); err == nil {
		t.Fatal("oversized workload sync must fail")
	}

	// Upsert one changed workload and add a new one; stale worker row is pruned.
	t1 := t0.Add(10 * time.Minute)
	res, err = st.SyncClusterWorkloads(ctx, orgID, "prod-us", "agent", true, []ClusterWorkloadInput{
		{Namespace: "edge", Workload: "web", Kind: "Deployment", ImageReference: "ghcr.io/acme/web:1.0", Repository: "ghcr.io/acme/web", Tag: "1.0", Digest: digestB, Environment: "production", Node: "n3", Source: "agent", ObservedAt: t1},
		{Namespace: "edge", Workload: "api", Kind: "StatefulSet", ImageReference: "ghcr.io/acme/api:1.0", Repository: "ghcr.io/acme/api", Tag: "1.0", Environment: "unknown", Source: "agent", ObservedAt: t1},
	})
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if res.SyncedCount != 2 || res.PrunedCount != 2 {
		t.Fatalf("second sync = %+v, want synced 2 pruned 2 (namespace identity replaces stale rows)", res)
	}
	rows, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Limit: 100})
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("list after prune total=%d len=%d err=%v", total, len(rows), err)
	}
	byWorkload := map[string]ClusterWorkloadRow{}
	for _, row := range rows {
		byWorkload[row.Workload] = row
	}
	web := byWorkload["web"]
	if web.Namespace != "edge" || web.Tag != "1.0" || web.Digest != digestB || web.Node != "n3" ||
		!web.ObservedAt.Equal(t1) || web.ID == webID || web.ID != res.Workloads[0].ID {
		t.Fatalf("upserted web = %+v", web)
	}
	if _, ok := byWorkload["worker"]; ok {
		t.Fatalf("stale worker row was not pruned")
	}

	// Another source does not prune the agent source rows.
	if _, err := st.SyncClusterWorkloads(ctx, orgID, "prod-us", "manual", true, []ClusterWorkloadInput{
		{Namespace: "ops", Workload: "cron", Kind: "CronJob", ImageReference: "ghcr.io/acme/cron:1.0", Repository: "ghcr.io/acme/cron", Tag: "1.0", Environment: "development", Source: "manual", ObservedAt: t1},
	}); err != nil {
		t.Fatalf("manual source sync: %v", err)
	}
	if _, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Limit: 100}); err != nil || total != 3 {
		t.Fatalf("total after manual sync = %d err=%v, want 3", total, err)
	}
	// prune=false with an empty snapshot does not delete rows.
	if res, err := st.SyncClusterWorkloads(ctx, orgID, "prod-us", "agent", false, nil); err != nil || res.PrunedCount != 0 {
		t.Fatalf("prune=false empty sync = %+v err=%v", res, err)
	}
	// prune=true with an empty snapshot clears the default source only.
	if res, err := st.SyncClusterWorkloads(ctx, orgID, "prod-us", "agent", true, nil); err != nil || res.PrunedCount != 2 {
		t.Fatalf("prune=true empty sync = %+v err=%v, want pruned 2", res, err)
	}
	if _, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Limit: 100}); err != nil || total != 1 {
		t.Fatalf("total after source prune = %d err=%v, want 1", total, err)
	}
	// Filters and pagination.
	if rows, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Environment: "development", Limit: 1}); err != nil || total != 1 || len(rows) != 1 || rows[0].Workload != "cron" {
		t.Fatalf("environment filter rows=%+v total=%d err=%v", rows, total, err)
	}
	if rows, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Cluster: "missing", Limit: 10}); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("cluster filter rows=%+v total=%d err=%v", rows, total, err)
	}
	// Org isolation.
	if _, err := st.SyncClusterWorkloads(ctx, otherOrgID, "prod-us", "agent", true, []ClusterWorkloadInput{
		{Namespace: "default", Workload: "other", Kind: "Deployment", ImageReference: "ghcr.io/other/app:1", Repository: "ghcr.io/other/app", Tag: "1", Environment: "production", Source: "agent"},
	}); err != nil {
		t.Fatalf("other org sync: %v", err)
	}
	orgRows, orgTotal, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Limit: 100})
	if err != nil || orgTotal != 1 || len(orgRows) != 1 || orgRows[0].Workload != "cron" {
		t.Fatalf("org rows after other org sync = %+v total=%d err=%v", orgRows, orgTotal, err)
	}
	otherRows, otherTotal, err := st.ListClusterWorkloads(ctx, otherOrgID, ClusterWorkloadFilter{Limit: 100})
	if err != nil || otherTotal != 1 || len(otherRows) != 1 || otherRows[0].Workload != "other" {
		t.Fatalf("other org rows = %+v total=%d err=%v", otherRows, otherTotal, err)
	}
}

func TestClusterWorkloadNamespaceIdentityDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	t0 := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	res, err := st.SyncClusterWorkloads(ctx, orgID, "prod-eu", "agent", false, []ClusterWorkloadInput{
		{Namespace: "prod", Workload: "web", Kind: "Deployment", ImageReference: "ghcr.io/acme/web:1.0", Repository: "ghcr.io/acme/web", Tag: "1.0", Environment: "production", Node: "n1", Source: "agent", ObservedAt: t0},
		{Namespace: "staging", Workload: "web", Kind: "Deployment", ImageReference: "ghcr.io/acme/web:1.0", Repository: "ghcr.io/acme/web", Tag: "1.0", Environment: "staging", Node: "n2", Source: "agent", ObservedAt: t0},
	})
	if err != nil {
		t.Fatalf("multi-namespace single sync: %v", err)
	}
	if res.SyncedCount != 2 || len(res.Workloads) != 2 || res.Workloads[0].ID == res.Workloads[1].ID {
		t.Fatalf("multi-namespace single sync = %+v", res)
	}
	prodID := res.Workloads[0].ID
	stagingID := res.Workloads[1].ID
	rows, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Cluster: "prod-eu", Limit: 100})
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("list after multi-namespace sync total=%d len=%d err=%v", total, len(rows), err)
	}
	byNamespace := map[string]ClusterWorkloadRow{}
	for _, row := range rows {
		byNamespace[row.Namespace] = row
	}
	if byNamespace["prod"].ID != prodID || byNamespace["prod"].Node != "n1" || byNamespace["staging"].ID != stagingID || byNamespace["staging"].Node != "n2" {
		t.Fatalf("multi-namespace rows = %+v", rows)
	}
	t1 := t0.Add(time.Minute)
	res, err = st.SyncClusterWorkloads(ctx, orgID, "prod-eu", "agent", false, []ClusterWorkloadInput{
		{Namespace: "staging", Workload: "web", Kind: "Deployment", ImageReference: "ghcr.io/acme/web:1.0", Repository: "ghcr.io/acme/web", Tag: "1.0", Environment: "staging", Node: "n9", Source: "agent", ObservedAt: t1},
	})
	if err != nil {
		t.Fatalf("sequential prune=false sync: %v", err)
	}
	if res.SyncedCount != 1 || res.PrunedCount != 0 || res.Workloads[0].ID != stagingID || res.Workloads[0].Node != "n9" {
		t.Fatalf("sequential prune=false sync = %+v, want staging row updated in place", res)
	}
	rows, total, err = st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Cluster: "prod-eu", Limit: 100})
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("list after sequential sync total=%d len=%d err=%v", total, len(rows), err)
	}
	byNamespace = map[string]ClusterWorkloadRow{}
	for _, row := range rows {
		byNamespace[row.Namespace] = row
	}
	if byNamespace["prod"].ID != prodID || byNamespace["prod"].Node != "n1" {
		t.Fatalf("sequential staging sync replaced prod row: %+v", byNamespace["prod"])
	}
	if byNamespace["staging"].ID != stagingID || byNamespace["staging"].Node != "n9" {
		t.Fatalf("sequential staging sync = %+v", byNamespace["staging"])
	}
}

func TestClusterWorkloadDigestFindingAndKEVCorrelationDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)
	project := newDBTestProject(t, st, ctx, orgID, "cluster-kev", "active")
	const digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	conn, err := st.CreateRegistryConnection(ctx, RegistryConnection{
		OrgID: orgID, Name: "ghcr-" + uuid.NewString()[:6], RegistryURL: "https://ghcr.io", Status: "connected",
	})
	if err != nil {
		t.Fatalf("CreateRegistryConnection: %v", err)
	}
	digestRow, err := st.UpsertRegistryImageDigest(ctx, RegistryImageDigest{
		OrgID: orgID, RegistryConnectionID: conn.ID, ProjectID: &project.ID,
		Repository: "acme/app", Tag: "1.2.3", Digest: digest,
	})
	if err != nil {
		t.Fatalf("UpsertRegistryImageDigest: %v", err)
	}
	// Seed a real container-vulnerabilities scan targeting the registry digest.
	sum := sha256.Sum256([]byte("container-" + digest))
	inputDigest := hex.EncodeToString(sum[:])
	finished := time.Now().UTC().Add(-5 * time.Minute)
	scanReq, _, err := st.PersistCIIngestScan(ctx, CIIngestScanParams{
		OrgID: orgID, ProjectID: project.ID, RequestedBy: userID,
		ScanRequestID: uuid.New(), ScanRunID: uuid.New(),
		ScanType: string(scancontract.ScanContainerVulnerabilities),
		Target: scancontract.ScanTarget{
			Kind: scancontract.TargetContainerImage, Reference: digest, ImageName: "ghcr.io/acme/app",
		},
		Engine: scancontract.EngineSpec{Name: "grype", Version: "0.87.0", ConfigSHA256: strings.Repeat("a", 64)},
		Isolation: scancontract.IsolationPolicy{
			NetworkPolicy: "controlled-egress", CredentialMode: "none",
			ReadOnlyRootFilesystem: true, NoNewPrivileges: true, MaxOutputBytes: 1 << 20, MaxArtifactBytes: 2 << 20,
			MaxMemoryMiB: 256, MaxPIDs: 16, MaxCPUMillicores: 1000, MaxDiskMiB: 128,
		},
		InputDigest: inputDigest, IdempotencyKey: "cluster-kev-" + uuid.NewString(),
		NormalizedArtifact: scancontract.ArtifactRef{
			Kind: scancontract.ArtifactNormalizedOutput, Storage: "control-plane",
			Key:    "orgs/" + orgID.String() + "/scan-runs/" + uuid.NewString() + "/normalized/ci.json",
			SHA256: inputDigest, SizeBytes: 256, MediaType: "application/json", Schema: evidence.NormalizedSchema,
		},
		Evidence: ScanEvidenceInput{
			ScanType: string(scancontract.ScanContainerVulnerabilities), Schema: evidence.NormalizedSchema,
			InputScope: evidence.InputScopeFullRepository, NormalizedSHA256: inputDigest,
			Findings: []ScanFinding{
				{VulnerabilityID: "CVE-2026-1111", Summary: "KEV container library", Severity: "HIGH",
					PackagePURL: "pkg:deb/debian/openssl@3.0.1", PackageName: "openssl", PackageVersion: "3.0.1",
					Ecosystem: "docker", SourcePath: "/usr/lib/x86_64-linux-gnu/libssl.so", SeveritySource: "nvd"},
				{VulnerabilityID: "CVE-2026-2222", Summary: "non-KEV advisory", Severity: "LOW",
					PackagePURL: "pkg:deb/debian/zlib@1.2.11", PackageName: "zlib", PackageVersion: "1.2.11",
					Ecosystem: "docker", SourcePath: "/usr/lib/x86_64-linux-gnu/libz.so", SeveritySource: "nvd"},
			},
		},
		FinishedAt: finished,
	})
	if err != nil {
		t.Fatalf("PersistCIIngestScan: %v", err)
	}
	if err := st.SetRegistryImageDigestScan(ctx, orgID, digestRow.ID, &project.ID, scanReq.ID); err != nil {
		t.Fatalf("SetRegistryImageDigestScan: %v", err)
	}
	src, err := st.EnsureIntelligenceSource(ctx, IntelligenceSource{
		OrgID: orgID, Key: "kev-" + uuid.NewString()[:6], Name: "KEV test",
		UpstreamURL: "https://example.invalid/kev.json", License: "CC0", Attribution: "test",
		RedistributionClass: "green", Transformer: "kev-json", NormalizationVersion: 1,
	})
	if err != nil {
		t.Fatalf("EnsureIntelligenceSource: %v", err)
	}
	epss := 0.91
	if err := st.ReplaceIntelligenceItems(ctx, orgID, src.ID, []IntelligenceItemInput{
		{ExternalID: "CVE-2026-1111", KEVExploited: true, EPSSScore: &epss,
			VulnerabilityName: "OpenSSL container bug", Raw: json.RawMessage(`{"cve":"CVE-2026-1111"}`),
			RawSHA256: strings.Repeat("1", 64)},
		{ExternalID: "CVE-2026-2222", KEVExploited: false,
			Raw: json.RawMessage(`{"cve":"CVE-2026-2222"}`), RawSHA256: strings.Repeat("2", 64)},
	}); err != nil {
		t.Fatalf("ReplaceIntelligenceItems: %v", err)
	}
	if err := st.RebuildIntelligenceMatches(ctx, orgID); err != nil {
		t.Fatalf("RebuildIntelligenceMatches: %v", err)
	}

	t0 := time.Now().UTC().Add(-time.Minute)
	_, err = st.SyncClusterWorkloads(ctx, orgID, "prod", "agent", true, []ClusterWorkloadInput{
		{Namespace: "default", Workload: "web", Kind: "Deployment", ImageReference: "ghcr.io/acme/app:1.2.3",
			Repository: "ghcr.io/acme/app", Tag: "1.2.3", Environment: "production", ObservedAt: t0},
		{Namespace: "default", Workload: "api", Kind: "Deployment", ImageReference: "ghcr.io/acme/app@" + digest,
			Repository: "ghcr.io/acme/app", Digest: digest, Environment: "production", ObservedAt: t0},
		{Namespace: "default", Workload: "wrong-digest", Kind: "Deployment",
			ImageReference: "ghcr.io/acme/app@sha256:" + strings.Repeat("d", 64),
			Repository:     "ghcr.io/acme/app", Digest: "sha256:" + strings.Repeat("d", 64), Environment: "production", ObservedAt: t0},
	})
	if err != nil {
		t.Fatalf("SyncClusterWorkloads: %v", err)
	}

	rows, total, err := st.ListClusterWorkloads(ctx, orgID, ClusterWorkloadFilter{Limit: 100})
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("ListClusterWorkloads total=%d len=%d err=%v", total, len(rows), err)
	}
	byName := map[string]ClusterWorkloadRow{}
	for _, row := range rows {
		byName[row.Workload] = row
	}
	web := byName["web"]
	if web.MatchedDigest != digest || web.MatchedTag != "1.2.3" || web.ProjectID == nil || *web.ProjectID != project.ID ||
		web.FindingCount != 2 || web.KEVFindingCount != 1 || !web.KEVExploited || web.MaxSeverity != "HIGH" ||
		web.ScanRequestID == nil || *web.ScanRequestID != scanReq.ID {
		t.Fatalf("web matched row = %+v", web)
	}
	api := byName["api"]
	if api.MatchedDigest != digest || api.FindingCount != 2 || api.KEVFindingCount != 1 || !api.KEVExploited {
		t.Fatalf("api explicit digest row = %+v", api)
	}
	wrong := byName["wrong-digest"]
	if wrong.MatchedDigest != "" || wrong.ProjectID != nil || wrong.FindingCount != 0 || wrong.KEVFindingCount != 0 || wrong.KEVExploited {
		t.Fatalf("wrong explicit digest must not fall back to repository/tag: %+v", wrong)
	}

	report, err := st.RuntimeKEVReport(ctx, orgID, 50)
	if err != nil {
		t.Fatalf("RuntimeKEVReport: %v", err)
	}
	if report.Summary.Workloads != 3 || report.Summary.MatchedDigests != 1 || report.Summary.KEVFindings != 1 || report.Truncated {
		t.Fatalf("report summary = %+v truncated=%v", report.Summary, report.Truncated)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("report findings = %+v, want 1", report.Findings)
	}
	f := report.Findings[0]
	if f.VulnerabilityID != "CVE-2026-1111" || !f.KEVExploited || f.MatchedDigest != digest ||
		f.ProjectID == nil || *f.ProjectID != project.ID || f.ProjectName != project.RepoFullName ||
		f.WorkloadID == uuid.Nil || (f.Workload != "web" && f.Workload != "api") ||
		f.ScanRequestID != scanReq.ID || f.ScanRunID == uuid.Nil ||
		len(f.KEVExternalIDs) != 1 || f.KEVExternalIDs[0] != "CVE-2026-1111" ||
		f.MaxEPSS == nil || *f.MaxEPSS < 0.90 || f.Severity != "HIGH" {
		t.Fatalf("runtime KEV finding = %+v", f)
	}
	if otherOrgReport, err := st.RuntimeKEVReport(ctx, uuid.New(), 50); err != nil ||
		otherOrgReport.Summary.Workloads != 0 || len(otherOrgReport.Findings) != 0 {
		t.Fatalf("foreign org report = %+v err=%v", otherOrgReport, err)
	}
}
