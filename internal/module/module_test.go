package module

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func signedFixtureManifest(t *testing.T) (Manifest, ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		Schema: ManifestSchema, ID: "example-fixture-scanner", Version: "1.0.0", Type: TypeScanner,
		Entrypoint: "bin/example", Inputs: []string{InputFilesystem},
		Capabilities:   Capabilities{ReadScope: []string{"input"}},
		ResourceLimits: ResourceLimits{MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64, TimeoutSeconds: 300},
		Outputs:        Outputs{Schema: OutputSchema, Kind: "findings"},
		License:        "MIT",
		Provenance:     Provenance{Publisher: "Parcelot", SourceURL: "https://example.invalid/parcelot"},
	}
	if err := Sign(&m, priv); err != nil {
		t.Fatal(err)
	}
	return m, priv, pub
}

func fixtureArchive(t *testing.T, manifest Manifest, entrypoint string, body []byte, mode int64) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		name string
		data []byte
		mode int64
	}{
		{"manifest.json", manifestBytes, 0o644},
		{entrypoint, body, mode},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: entry.mode, Size: int64(len(entry.data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestManifestSignVerifyAndDigest(t *testing.T) {
	m, priv, pub := signedFixtureManifest(t)
	if err := m.Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	fingerprint, err := VerifySignature(m, []ed25519.PublicKey{pub})
	if err != nil || len(fingerprint) != 64 {
		t.Fatalf("VerifySignature fingerprint=%q err=%v", fingerprint, err)
	}
	digest1, err := m.Digest()
	if err != nil || !ValidateDigest(digest1) {
		t.Fatalf("Digest = %q err=%v", digest1, err)
	}
	tampered := m
	tampered.Version = "1.0.1"
	if _, err := VerifySignature(tampered, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("tampered manifest passed signature verification")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifySignature(m, []ed25519.PublicKey{otherPub}); err == nil {
		t.Fatal("wrong public key passed verification")
	}
	if _, err := VerifySignature(m, nil); err == nil {
		t.Fatal("empty trusted keys accepted")
	}
	resigned := m
	resigned.Signature = ""
	if err := Sign(&resigned, priv); err != nil {
		t.Fatal(err)
	}
	digest2, _ := resigned.Digest()
	if digest1 != digest2 {
		t.Fatalf("digest changed after re-signing identical manifest: %s vs %s", digest1, digest2)
	}
}

func TestManifestValidationRejectsUnsafeDeclarations(t *testing.T) {
	base, _, _ := signedFixtureManifest(t)
	cases := []struct {
		name string
		mut  func(*Manifest)
	}{
		{"schema", func(m *Manifest) { m.Schema = "other" }},
		{"id", func(m *Manifest) { m.ID = "Bad ID" }},
		{"version", func(m *Manifest) { m.Version = "bad version" }},
		{"type", func(m *Manifest) { m.Type = "plugin" }},
		{"entrypoint traversal", func(m *Manifest) { m.Entrypoint = "../bin/example" }},
		{"inputs", func(m *Manifest) { m.Inputs = []string{"network"} }},
		{"network host", func(m *Manifest) { m.Capabilities.NetworkAllowlist = []string{"https://example.invalid"} }},
		{"write scope traversal", func(m *Manifest) { m.Capabilities.WriteScope = []string{"../escape"} }},
		{"limits", func(m *Manifest) { m.ResourceLimits.MaxMemoryMiB = 1 }},
		{"timeout", func(m *Manifest) { m.ResourceLimits.TimeoutSeconds = 1 }},
		{"output schema", func(m *Manifest) { m.Outputs.Schema = "other" }},
		{"output kind", func(m *Manifest) { m.Outputs.Kind = "rules" }},
		{"license", func(m *Manifest) { m.License = "" }},
		{"signature", func(m *Manifest) { m.Signature = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			tc.mut(&m)
			m.Normalize()
			if err := m.Validate(); err == nil {
				t.Fatalf("invalid manifest accepted: %+v", m)
			}
		})
	}
}

func TestParseArchiveAndSignatureEnforcement(t *testing.T) {
	m, _, pub := signedFixtureManifest(t)
	archive := fixtureArchive(t, m, "bin/example", []byte("#!/bin/sh\necho ok\n"), 0o755)
	parsed, entries, err := ParseArchive(archive)
	if err != nil {
		t.Fatalf("ParseArchive: %v", err)
	}
	if parsed.ID != m.ID || len(entries) != 1 || entries[0].Path != "bin/example" || entries[0].Mode != 0o755 {
		t.Fatalf("parsed archive = %+v entries=%+v", parsed, entries)
	}
	if _, err := VerifySignature(parsed, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("signature lost through archive: %v", err)
	}

	// Non-executable entrypoint and traversal entries are rejected.
	badMode := fixtureArchive(t, m, "bin/example", []byte("script"), 0o644)
	if _, _, err := ParseArchive(badMode); err == nil || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("non-executable entrypoint error = %v", err)
	}
	var bad bytes.Buffer
	gz := gzip.NewWriter(&bad)
	tw := tar.NewWriter(gz)
	mb, _ := json.Marshal(m)
	_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(mb)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(mb)
	_ = tw.WriteHeader(&tar.Header{Name: "../escape", Mode: 0o755, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	if _, _, err := ParseArchive(bad.Bytes()); err == nil {
		t.Fatal("archive traversal entry accepted")
	}
	if _, _, err := ParseArchive(nil); err == nil {
		t.Fatal("empty archive accepted")
	}
}

func TestParseOutputStampsProvenanceAndRejectsBadKinds(t *testing.T) {
	m, _, _ := signedFixtureManifest(t)
	digest, _ := m.Digest()
	output := map[string]any{
		"schema": OutputSchema,
		"packages": []map[string]any{{
			"ecosystem": "generic", "name": "example-fixture", "version": "1.0.0", "purl": "pkg:generic/example-fixture@1.0.0",
			"source_path": "README.md", "source_type": "file", "dependency_groups": []string{},
		}},
		"findings": []map[string]any{{
			"id": "MOD-EXAMPLE-001", "summary": "fixture marker", "severity": "MEDIUM",
			"package_purl": "pkg:generic/example-fixture@1.0.0", "package_name": "example-fixture", "package_version": "1.0.0",
			"ecosystem": "generic", "source_path": "README.md", "finding_kind": "package_risk",
			"reachability_tier": "dependency", "source_provenance": map[string]any{"marker": "x"},
		}},
		"warnings": []string{},
	}
	raw, _ := json.Marshal(output)
	out, err := ParseOutput(raw, m, digest)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if out.Schema != "parcelot.scan.normalized.v1" || out.ScanType != "module" || len(out.Findings) != 1 {
		t.Fatalf("normalized output = %+v", out)
	}
	provenance := out.Findings[0].SourceProvenance
	if provenance["module_id"] != m.ID || provenance["module_version"] != m.Version || provenance["module_manifest_sha256"] != digest || provenance["marker"] != "x" {
		t.Fatalf("provenance = %#v", provenance)
	}
	output["findings"].([]map[string]any)[0]["finding_kind"] = "invented"
	raw, _ = json.Marshal(output)
	if _, err := ParseOutput(raw, m, digest); err == nil {
		t.Fatal("unsupported finding_kind accepted")
	}
	if _, err := ParseOutput([]byte(`{"schema":"wrong","packages":[],"findings":[]}`), m, digest); err == nil {
		t.Fatal("wrong output schema accepted")
	}
}

func TestIsolationPolicyFromCapabilities(t *testing.T) {
	m, _, _ := signedFixtureManifest(t)
	policy := IsolationPolicy(m)
	if policy.NetworkPolicy != "none" || len(policy.AllowedEgress) != 0 || !policy.ReadOnlyWorkspace {
		t.Fatalf("no-capability policy = %+v", policy)
	}
	m.Capabilities.NetworkAllowlist = []string{"registry.example.com"}
	m.Capabilities.WriteScope = []string{"tmp"}
	policy = IsolationPolicy(m)
	if policy.NetworkPolicy != "controlled-egress" || len(policy.AllowedEgress) != 1 || policy.AllowedEgress[0] != "registry.example.com" || policy.ReadOnlyWorkspace {
		t.Fatalf("declared-capability policy = %+v", policy)
	}
}

func TestParseTrustedKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseTrustedKeys(" , ")
	if err != nil || len(keys) != 0 {
		t.Fatalf("empty keys = %v err=%v", keys, err)
	}
	valid := base64.StdEncoding.EncodeToString(pub)
	keys, err = ParseTrustedKeys(valid + "," + valid)
	if err != nil || len(keys) != 2 || !bytes.Equal(keys[0], pub) {
		t.Fatalf("valid keys = %v err=%v", keys, err)
	}
	if _, err := ParseTrustedKeys("bad,notbase64"); err == nil {
		t.Fatal("invalid keys accepted")
	}
}
