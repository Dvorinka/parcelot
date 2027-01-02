package intel

import (
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/airgap"
)

func snapshotTestSources() []SnapshotSource {
	ts := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	return []SnapshotSource{{
		Key: "osv-mirror:npm", Name: "OSV npm", Digest: strings.Repeat("a", 64), ItemCount: 2,
		DataAsOf: &ts, License: "CC-BY-4.0", Attribution: "OSV.dev",
		RedistributionClass: "attribution", Transformer: "parcelot-intel-osv-npm",
		NormalizationVersion: 1, PayloadFiles: []string{"osv_mirror/npm.jsonl"},
	}}
}

func TestSnapshotManifestSignVerifyAndTamperRejection(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	m, err := BuildSnapshotManifest(created, SnapshotBundleFull, "", snapshotTestSources(), keys.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("BuildSnapshotManifest: %v", err)
	}
	if !strings.HasPrefix(m.SnapshotID, "isnap-") || m.Signature.KeyID != keys.KeyID || m.Signature.Algorithm != "Ed25519" {
		t.Fatalf("manifest = %+v", m)
	}
	if err := ValidateSnapshotManifest(m, keys.PublicKeyPEM); err != nil {
		t.Fatalf("ValidateSnapshotManifest: %v", err)
	}
	// Same inputs produce the same snapshot id; changing a digest changes it.
	again, err := BuildSnapshotManifest(created, SnapshotBundleFull, "", snapshotTestSources(), keys.PrivateKeyPEM)
	if err != nil || again.SnapshotID != m.SnapshotID {
		t.Fatalf("deterministic id: %v %q != %q", err, again.SnapshotID, m.SnapshotID)
	}
	changed := snapshotTestSources()
	changed[0].Digest = strings.Repeat("b", 64)
	diff, _ := BuildSnapshotManifest(created, SnapshotBundleFull, "", changed, keys.PrivateKeyPEM)
	if diff.SnapshotID == m.SnapshotID {
		t.Fatal("changed source digest kept the same snapshot id")
	}

	// Tampered digest without re-signing is rejected.
	tampered := m
	tampered.Sources = append([]SnapshotSource(nil), m.Sources...)
	tampered.Sources[0].Digest = strings.Repeat("c", 64)
	if err := ValidateSnapshotManifest(tampered, keys.PublicKeyPEM); err == nil {
		t.Fatal("tampered digest accepted")
	}
	// Wrong public key rejected.
	wrong, _ := airgap.GenerateKeyPair()
	if err := ValidateSnapshotManifest(m, wrong.PublicKeyPEM); err == nil {
		t.Fatal("wrong key accepted")
	}
	// Delta requires a base id and full rejects one.
	if _, err := BuildSnapshotManifest(created, SnapshotBundleDelta, "", snapshotTestSources(), keys.PrivateKeyPEM); err == nil {
		t.Fatal("delta without base accepted")
	}
	if _, err := BuildSnapshotManifest(created, SnapshotBundleFull, m.SnapshotID, snapshotTestSources(), keys.PrivateKeyPEM); err == nil {
		t.Fatal("full with base accepted")
	}
	delta, err := BuildSnapshotManifest(created, SnapshotBundleDelta, m.SnapshotID, changed, keys.PrivateKeyPEM)
	if err != nil || delta.BaseSnapshotID != m.SnapshotID || delta.BundleType != SnapshotBundleDelta {
		t.Fatalf("delta manifest = %+v err=%v", delta, err)
	}
	// Decode rejects unknown fields.
	raw, _ := EncodeSnapshotManifest(m)
	if _, err := DecodeSnapshotManifest(raw); err != nil {
		t.Fatalf("DecodeSnapshotManifest: %v", err)
	}
	if _, err := DecodeSnapshotManifest([]byte(`{"schema":"x","extra":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
}
