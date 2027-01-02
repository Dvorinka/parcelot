package airgap

import (
	"testing"
	"time"
)

func TestSecurityBundleRoundTripAndTamperRejection(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	raw, _, sm, err := ExportSecurityBundle(SecurityBundleInput{
		PrivateKeyPEM: kp.PrivateKeyPEM,
		YARARuleSets: []SecurityRuleItem{{
			Name: "fixture-yara", Kind: "yara", Version: "1.0.0",
			License: "MIT", Attribution: "Parcelot Fixture",
			Content: "rule Test { strings: $a = \"abc\" condition: $a }", ExpiresAt: &exp,
		}},
		ClamAVMetadata: []SecurityRuleItem{{
			Name: "daily-meta", Kind: "clamav", Version: "27000",
			License: "GPL-2.0-only", Attribution: "ClamAV operator-supplied",
			Content: "{\"signature_count\": 1}", ExpiresAt: &exp,
		}},
		ThreatFeeds: []SecurityThreatFeedItem{{
			Name: "local-iocs", License: "CC0", Attribution: "Internal",
			FreshnessSLOHours: 24,
			Entries: []SecurityThreatEntryInput{{
				IndicatorType: "domain", Value: "bad.evilnet.biz",
				Confidence: "high", Severity: "CRITICAL", ExpiresAt: &exp,
			}},
		}},
	})
	if err != nil {
		t.Fatalf("ExportSecurityBundle: %v", err)
	}
	if sm.Schema != SecurityBundleSchema {
		t.Fatalf("unexpected schema %q", sm.Schema)
	}

	parsed, err := VerifyAndReadSecurityBundle(raw, kp.PublicKeyPEM, nil, Limits{})
	if err != nil {
		t.Fatalf("VerifyAndReadSecurityBundle: %v", err)
	}
	if len(parsed.YARARuleSets) != 1 || len(parsed.ClamAVMetadata) != 1 || len(parsed.ThreatFeeds) != 1 || len(parsed.ThreatFeeds[0].Entries) != 1 {
		t.Fatalf("unexpected parsed bundle counts: %+v", parsed)
	}

	// Tampering any byte in the archive must fail closed.
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)/2] ^= 0xff
	if _, err := VerifyAndReadSecurityBundle(tampered, kp.PublicKeyPEM, nil, Limits{}); err == nil {
		t.Fatal("expected tampered security bundle to be rejected")
	}

	// Wrong public key must fail closed.
	otherKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndReadSecurityBundle(raw, otherKP.PublicKeyPEM, nil, Limits{}); err == nil {
		t.Fatal("expected wrong-key security bundle to be rejected")
	}
}
