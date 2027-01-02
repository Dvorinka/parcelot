package secgraph

import (
	"strings"
	"testing"
	"time"
)

func TestBuildRanksSevenHopChainAndFormatsDOT(t *testing.T) {
	records := []ChainRecord{
		{
			ProjectID:         "p1",
			ProjectName:       "payments",
			ScanRequestID:     "s1",
			PackageName:       "openssl",
			PackageVersion:    "3.0.1",
			PackagePURL:       "pkg:generic/openssl@3.0.1",
			Ecosystem:         "generic",
			VulnerabilityID:   "CVE-2026-0001",
			Severity:          "CRITICAL",
			Reachability:      "reachable",
			ReachabilityTier:  "runtime",
			KEVExploited:      true,
			ImageRef:          "ghcr.io/example/payments:1.0",
			ImageDigest:       "sha256:" + strings.Repeat("a", 64),
			AttestationStatus: "verified",
			DeploymentName:    "payments-prod",
			DeploymentEnv:     "production",
			RuntimeNamespace:  "prod",
			RuntimeWorkload:   "deployment/payments",
			Owner:             "@payments-team",
		},
		{
			ProjectID:       "p2",
			ProjectName:     "docs",
			PackageName:     "lodash",
			PackageVersion:  "4.17.20",
			PackagePURL:     "pkg:npm/lodash@4.17.20",
			Ecosystem:       "npm",
			VulnerabilityID: "CVE-2026-0002",
			Severity:        "LOW",
			Reachability:    "unreachable",
			DeploymentEnv:   "development",
			Owner:           "@docs-team",
		},
	}

	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	full := Build(records, Filter{}, now)
	if full.Schema != Schema || full.Summary.TotalPaths != 2 || full.Summary.ReachableProductionPaths != 1 || full.Summary.RuntimeLivePaths != 1 || full.Summary.KEVPaths != 1 {
		t.Fatalf("unexpected summary: %+v", full.Summary)
	}
	if full.AttackPaths[0].ProjectID != "p1" {
		t.Fatalf("expected p1 ranked first, got %s", full.AttackPaths[0].ProjectID)
	}
	if full.AttackPaths[0].EvidenceLinks["scan"] != "/scans/s1" {
		t.Fatalf("missing scan evidence link: %+v", full.AttackPaths[0].EvidenceLinks)
	}

	filtered := Build(records, Filter{ReachableOnly: true, ProductionOnly: true, Owner: "payments-team"}, now)
	if len(filtered.AttackPaths) != 1 || filtered.Summary.NodeCount != 7 || filtered.Summary.EdgeCount != 6 {
		t.Fatalf("expected 7-node 6-edge chain, got paths=%d nodes=%d edges=%d", len(filtered.AttackPaths), filtered.Summary.NodeCount, filtered.Summary.EdgeCount)
	}

	dot := FormatDOT(filtered)
	for _, want := range []string{"digraph parcelot_security_graph", "depends_on", "affected_by", "packaged_in", "deployed_as", "running_as", "owned_by"} {
		if !strings.Contains(dot, want) {
			t.Fatalf("DOT missing %q:\n%s", want, dot)
		}
	}
}
