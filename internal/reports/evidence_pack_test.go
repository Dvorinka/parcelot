package reports

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestBuildEvidencePackAllProfilesAndSignature(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	facts := EvidencePackFacts{
		OrgID:            "org-1",
		ProjectsCount:    5,
		ScanRunsCount:    12,
		SBOMsCount:       5,
		FindingsTotal:    10,
		FindingsCritical: 1,
		AssessmentsCount: 3,
		AuditEventsCount: 50,
		HasCBOMSnapshot:  true,
	}
	for _, prof := range []string{"soc2", "iso27001", "nis2", "cra", "nist_ssdf"} {
		pack, err := BuildEvidencePack(prof, facts, time.Now().UTC(), priv)
		if err != nil {
			t.Fatalf("profile %s failed: %v", prof, err)
		}
		if len(pack.Controls) == 0 || pack.Signature == "" || pack.DigestSHA256 == "" {
			t.Fatalf("incomplete pack for %s: %+v", prof, pack)
		}
		if !strings.Contains(strings.ToLower(pack.Disclaimer), "not legal advice") {
			t.Fatalf("missing disclaimer: %s", pack.Disclaimer)
		}
	}
	if _, err := BuildEvidencePack("bogus", facts, time.Now().UTC(), nil); err == nil {
		t.Fatal("expected unsupported profile to fail")
	}
}
