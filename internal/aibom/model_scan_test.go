package aibom

import "testing"

func TestScanModelArtifactPickleAndSafetensors(t *testing.T) {
	// Malicious pickle bytes (static test vector; never executed).
	evil := append([]byte{0x80, 0x04}, []byte("cposix\nsystem\n(S'id'\ntR.")...)
	findings := ScanModelArtifact("weights.pkl", evil, false)
	if len(findings) < 2 {
		t.Fatalf("expected missing signature + critical pickle finding, got %+v", findings)
	}
	foundCrit := false
	for _, f := range findings {
		if f.RuleID == "PARCELOT-MODEL-002" && f.Severity == "CRITICAL" {
			foundCrit = true
		}
	}
	if !foundCrit {
		t.Fatalf("expected PARCELOT-MODEL-002 critical, got %+v", findings)
	}

	// Valid signed safetensors file passes clean.
	hdr := []byte(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`)
	buf := make([]byte, 8+len(hdr)+4)
	buf[0] = byte(len(hdr))
	copy(buf[8:], hdr)
	clean := ScanModelArtifact("model.safetensors", buf, true)
	if len(clean) != 0 {
		t.Fatalf("expected clean signed safetensors, got %+v", clean)
	}
}
