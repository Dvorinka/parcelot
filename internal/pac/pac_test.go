package pac

import (
	"testing"
	"time"
)

func TestParseYAMLAndEvaluateWithExemption(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	raw := []byte(`
schema: parcelot.policy.v1
name: prod-gate
fail_mode: fail_closed
block_reachable_kev: true
require_sbom: true
require_verified_provenance: true
max_critical: 0
exemptions:
  - id: EX-1
    target: prod/legacy-api
    reason: approved migration window
    expires_at: 2027-02-01T00:00:00Z
  - id: EX-OLD
    target: prod/expired-app
    reason: expired waiver
    expires_at: 2026-12-01T00:00:00Z
`)
	b, err := ParseBundle("yaml", raw)
	if err != nil {
		t.Fatal(err)
	}
	denied := Evaluate(b, WorkloadFacts{Namespace: "prod", WorkloadName: "expired-app", HasSBOM: false, ReachableKEVCount: 1}, now)
	if denied.Allowed || len(denied.Reasons) < 2 {
		t.Fatalf("expected denied workload, got %+v", denied)
	}
	exempt := Evaluate(b, WorkloadFacts{Namespace: "prod", WorkloadName: "legacy-api", HasSBOM: false, ReachableKEVCount: 2}, now)
	if !exempt.Allowed || exempt.ExemptionID != "EX-1" {
		t.Fatalf("expected active exemption EX-1, got %+v", exempt)
	}
	clean := Evaluate(b, WorkloadFacts{Namespace: "prod", WorkloadName: "web", HasSBOM: true, VerifiedProvenance: true}, now)
	if !clean.Allowed {
		t.Fatalf("expected clean workload allowed, got %+v", clean)
	}
}
