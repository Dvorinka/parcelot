package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func maliciousTestSnapshot() store.MaliciousFeedSnapshot {
	def, _ := intel.Definition(intel.OpenSSFMaliciousKey)
	modified := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	item := store.IntelligenceItemInput{
		ExternalID: "MAL-2026-7001", Aliases: []string{"GHSA-1111-2222-3333"},
		Product: "evil-pkg", Notes: "Severity: critical. Malicious package.",
		EvidenceURL: "https://osv.dev/vulnerability/MAL-2026-7001",
		Raw:         json.RawMessage(`{"id":"MAL-2026-7001","summary":"fixture"}`), RawSHA256: strings.Repeat("1", 64),
		UpstreamModifiedAt: &modified,
	}
	return store.MaliciousFeedSnapshot{Sources: []store.MaliciousFeedSourceItems{{
		Source: store.IntelligenceSource{
			Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: def.License,
			Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
			ItemCount: 1, RawSHA256: strings.Repeat("a", 64), UpstreamRevision: "2026-12-30T00:00:00Z",
		},
		Items: []store.IntelligenceItemInput{item}, ExportedItemCount: 1, Subset: false,
	}}}
}

func TestAirgapMaliciousFeedBundleRoundTripAndValidation(t *testing.T) {
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw, manifest, err := buildAirgapBundle(nil, func() *store.MaliciousFeedSnapshot {
		snap := maliciousTestSnapshot()
		return &snap
	}(), keys.PrivateKeyPEM, 1<<20)
	if err != nil {
		t.Fatalf("buildAirgapBundle: %v", err)
	}
	if len(manifest.Files) != 3 {
		t.Fatalf("manifest files = %+v", manifest.Files)
	}
	parsed, err := parseAirgapBundle(raw, keys.PublicKeyPEM)
	if err != nil {
		t.Fatalf("parseAirgapBundle: %v", err)
	}
	if parsed.Snapshot == nil || parsed.Snapshot.Schema != intel.SnapshotSchema || len(parsed.Snapshot.Sources) != 1 ||
		parsed.Snapshot.Sources[0].Key != intel.OpenSSFMaliciousKey || len(parsed.Snapshot.Sources[0].Digest) != 64 {
		t.Fatalf("parsed snapshot manifest = %+v", parsed.Snapshot)
	}
	if parsed.Malicious == nil || len(parsed.Malicious.Sources) != 1 || len(parsed.Malicious.Items[intel.OpenSSFMaliciousKey]) != 1 {
		t.Fatalf("parsed malicious payload = %+v", parsed.Malicious)
	}
	meta := parsed.Malicious.Sources[0]
	if meta.Key != intel.OpenSSFMaliciousKey || meta.License != "CC-BY-4.0" || meta.NormalizationVersion != 1 ||
		meta.UpstreamRevision != "2026-12-30T00:00:00Z" || meta.SourceRawSHA256 != strings.Repeat("a", 64) || meta.Subset {
		t.Fatalf("parsed malicious meta = %+v", meta)
	}
	item := parsed.Malicious.Items[intel.OpenSSFMaliciousKey][0]
	if item.ExternalID != "MAL-2026-7001" || item.RawSHA256 != strings.Repeat("1", 64) || len(item.Raw) == 0 {
		t.Fatalf("parsed malicious item = %+v", item)
	}

	// Wrong key and tampered bundle fail verification.
	wrong, _ := airgap.GenerateKeyPair()
	if _, err := parseAirgapBundle(raw, wrong.PublicKeyPEM); err == nil {
		t.Fatal("wrong key accepted")
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)/2] ^= 0xff
	if _, err := parseAirgapBundle(tampered, keys.PublicKeyPEM); err == nil {
		t.Fatal("tampered bundle accepted")
	}

	// A signed bundle with wrong license metadata is rejected before import.
	makeBundle := func(files map[string]string) []byte {
		t.Helper()
		dir := t.TempDir()
		for name, content := range files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(t.TempDir(), "bundle.tar.gz")
		if _, err := airgap.ExportBundle(airgap.ExportOptions{SourceDir: dir, OutputPath: out, PrivateKeyPEM: keys.PrivateKeyPEM}); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// A validly outer-signed bundle whose inner snapshot manifest signature is
	// tampered is rejected before any payload is applied.
	makeSnapshotBundle := func() []byte {
		t.Helper()
		itemLine, _ := json.Marshal(maliciousTestSnapshot().Sources[0].Items[0])
		payload := append(itemLine, '\n')
		ts := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
		sm, err := intel.BuildSnapshotManifest(ts, intel.SnapshotBundleFull, "", []intel.SnapshotSource{{
			Key: "malicious-unit", Name: "Unit feed", Digest: sha256Hex(payload), ItemCount: 1,
			DataAsOf: &ts, License: "CC-BY-4.0", PayloadFiles: []string{"malicious_feed/openssf-malicious.jsonl"},
		}}, keys.PrivateKeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		sm.Signature.Signature = "AAAA"
		rawSnapshot, _ := intel.EncodeSnapshotManifest(sm)
		def, _ := intel.Definition(intel.OpenSSFMaliciousKey)
		body := intel.MaliciousFeedSource{
			Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: def.License,
			Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
			Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
			UpstreamRevision: "rev", SourceRawSHA256: strings.Repeat("a", 64), SourceItemCount: 1, ExportedItemCount: 1,
		}
		sourcesJSON, _ := json.Marshal(intel.MaliciousFeedManifest{Schema: intel.MaliciousFeedSchema, Sources: []intel.MaliciousFeedSource{body}})
		return makeBundle(map[string]string{
			"malicious_feed/sources.json":            string(sourcesJSON),
			"malicious_feed/openssf-malicious.jsonl": string(payload),
			"snapshot/manifest.json":                 string(rawSnapshot),
		})
	}
	if _, err := parseAirgapBundle(makeSnapshotBundle(), keys.PublicKeyPEM); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered snapshot signature error = %v", err)
	}

	def, _ := intel.Definition(intel.OpenSSFMaliciousKey)
	badMeta := intel.MaliciousFeedSource{
		Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL, License: "WEIRD-LICENSE",
		Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
		Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
		UpstreamRevision: "rev", SourceRawSHA256: strings.Repeat("a", 64), SourceItemCount: 1, ExportedItemCount: 1,
	}
	manifestJSON, _ := json.Marshal(intel.MaliciousFeedManifest{Schema: intel.MaliciousFeedSchema, Sources: []intel.MaliciousFeedSource{badMeta}})
	itemJSON, _ := json.Marshal(maliciousTestSnapshot().Sources[0].Items[0])
	b := makeBundle(map[string]string{
		"malicious_feed/sources.json":            string(manifestJSON),
		"malicious_feed/openssf-malicious.jsonl": string(itemJSON) + "\n",
	})
	if _, err := parseAirgapBundle(b, keys.PublicKeyPEM); err == nil || !strings.Contains(err.Error(), "metadata does not match") {
		t.Fatalf("bad license metadata error = %v", err)
	}
}
