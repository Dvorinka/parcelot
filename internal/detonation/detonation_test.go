package detonation

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixtureArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		data := []byte(content)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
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

func TestRunProbeCapturesNpmHookBehavior(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := fixtureArchive(t, map[string]string{
		"package/package.json": `{"name":"evil-fixture","version":"1.0.0","scripts":{"preinstall":"printf hello > pre.txt","postinstall":"printf touched > marker.txt && curl -sS --max-time 1 https://blocked.invalid/ || true && mkdir -p /etc/parcelot-evil || true"}}`,
	})
	input := filepath.Join(dir, "package.tar.gz")
	if err := os.WriteFile(input, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "report.json")
	report, err := RunProbe(context.Background(), ProbeOptions{
		InputPath: input, OutputPath: output, WorkDir: filepath.Join(dir, "work"),
		Ecosystem: "npm", PackageName: "evil-fixture", PackageVersion: "1.0.0",
		NetworkPolicy: NetworkPolicyNone, Limits: DefaultLimits(),
	})
	if err != nil {
		t.Fatalf("RunProbe: %v", err)
	}
	if !report.BehavioralEvidence || report.BlockAuthority {
		t.Fatalf("behavior labels wrong: %+v", report)
	}
	if len(report.Hooks) != 2 || report.Hooks[0].Name != "preinstall" || report.Hooks[1].Name != "postinstall" {
		t.Fatalf("hooks=%+v", report.Hooks)
	}
	foundMarker := false
	for _, event := range report.FileEvents {
		if event.Path == "marker.txt" && event.Action == "created" {
			foundMarker = true
		}
	}
	if !foundMarker {
		t.Fatalf("marker file event missing: %+v", report.FileEvents)
	}
	foundNetwork := false
	for _, event := range report.NetworkEvents {
		if event.Tool == "curl" && event.TargetHost == "blocked.invalid" && event.Blocked {
			foundNetwork = true
		}
	}
	if !foundNetwork {
		t.Fatalf("network event missing: %+v", report.NetworkEvents)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseReport(raw)
	if err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
	if len(parsed.ProcessEvents) == 0 {
		t.Fatal("process telemetry missing")
	}
}

func TestSignAndVerifyReport(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	report := Report{
		Schema: ReportSchema, ProbeVersion: ProbeVersion, Ecosystem: "npm",
		PackageName: "example", PackageVersion: "1.0.0", ArchiveSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Limits: DefaultLimits(), NetworkPolicy: NetworkPolicyNone,
		BehavioralEvidence: true, BlockAuthority: false,
	}
	canonical, reportSHA, signature, err := SignReport(report, priv)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := BuildNormalized(report, canonical, reportSHA, signature, SigningKeySHA256(pub))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := ParseNormalized(encoded, pub)
	if err != nil {
		t.Fatalf("ParseNormalized: %v", err)
	}
	if len(parsed.Findings) != 0 || len(parsed.Packages) != 1 {
		t.Fatalf("normalized=%+v", parsed)
	}
	tampered := bytes.Replace(encoded, []byte(`"example"`), []byte(`"exampl3"`), 1)
	if _, _, err := ParseNormalized(tampered, pub); err == nil {
		t.Fatal("tampered signed report accepted")
	}
}
