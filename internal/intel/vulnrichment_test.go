package intel

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func fixtureZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVulnrichmentParserNormalizesCISAADPRecords(t *testing.T) {
	record := `{
	  "dataType":"CVE_RECORD",
	  "cveMetadata":{"cveId":"CVE-2025-32433","state":"PUBLISHED","datePublished":"2025-04-15T00:00:00Z","dateUpdated":"2025-05-01T12:00:00Z"},
	  "containers":{
	    "cna":{
	      "affected":[{"vendor":"Erlang","product":"Erlang/OTP"}],
	      "descriptions":[{"lang":"en","value":"Erlang SSH premature message handling"}],
	      "references":[{"url":"https://github.com/erlang/otp/security/advisories/1"}],
	      "problemTypes":[{"descriptions":[{"lang":"en","cweId":"CWE-288"}]}]
	    },
	    "adp":[{
	      "title":"CISA ADP Vulnrichment",
	      "providerMetadata":{"shortName":"CISA-ADP","dateUpdated":"2025-05-01T12:00:00Z"},
	      "metrics":[{"other":{"type":"ssvc","content":{"timestamp":"2025-05-01T00:00:00Z","options":[{"Exploitation":"active"},{"Automatable":"yes"},{"Technical Impact":"total"}]}}}],
	      "problemTypes":[{"descriptions":[{"lang":"en","cweId":"CWE-288"},{"lang":"en","cweId":"CWE-306"}]}]
	    }]
	  }
	}`
	rejected := `{"cveMetadata":{"cveId":"CVE-2025-0001","state":"REJECTED"},"containers":{"cna":{},"adp":[]}}`
	notEnriched := `{"cveMetadata":{"cveId":"CVE-2025-0002","state":"PUBLISHED"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"plain CNA"}]},"adp":[]}}`
	archive := fixtureZip(t, map[string]string{
		"vulnrichment-develop/README.md":                      "metadata",
		"vulnrichment-develop/2025/32xxx/CVE-2025-32433.json": record,
		"vulnrichment-develop/2025/0xxx/CVE-2025-0001.json":   rejected,
		"vulnrichment-develop/2025/0xxx/CVE-2025-0002.json":   notEnriched,
	})
	items, revision, err := ParseVulnrichment(archive, 100)
	if err != nil {
		t.Fatalf("ParseVulnrichment: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("items = %d, want 1: %+v", len(items), items)
	}
	item := items[0]
	if item.ExternalID != "CVE-2025-32433" || item.Product != "Erlang/OTP" || !strings.Contains(item.Notes, "CISA SSVC") || !strings.Contains(item.Notes, "Exploitation=active") {
		t.Fatalf("item = %+v", item)
	}
	if len(item.CWEs) != 2 || item.CWEs[0] != "CWE-288" || item.CWEs[1] != "CWE-306" {
		t.Fatalf("cwes = %v", item.CWEs)
	}
	if item.EvidenceURL != "https://www.cve.org/CVERecord?id=CVE-2025-32433" || len(item.ReferenceURLs) == 0 {
		t.Fatalf("evidence = %q refs=%v", item.EvidenceURL, item.ReferenceURLs)
	}
	if len(item.RawSHA256) != 64 || len(item.Raw) == 0 || item.UpstreamModifiedAt == nil || revision != "2025-05-01T12:00:00Z" {
		t.Fatalf("raw/digest/revision = %q %d mod=%v rev=%q", item.RawSHA256, len(item.Raw), item.UpstreamModifiedAt, revision)
	}
	// Malformed JSON fails closed.
	bad := fixtureZip(t, map[string]string{"2025/0xxx/CVE-2025-9999.json": "{"})
	if _, _, err := ParseVulnrichment(bad, 100); err == nil {
		t.Fatal("malformed Vulnrichment record accepted")
	}
	// Duplicate CVE records fail closed.
	dup := fixtureZip(t, map[string]string{
		"2025/0xxx/CVE-2025-32433.json": record,
		"2025/1xxx/CVE-2025-32433.json": record,
	})
	if _, _, err := ParseVulnrichment(dup, 100); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicate Vulnrichment error = %v", err)
	}
}

func TestParseCSAFAdvisoriesNormalizesProviderDocuments(t *testing.T) {
	doc := `{
	  "document":{"csaf_version":"2.0","title":"ACME Advisory","tracking":{"id":"ACME-SA-2026-001","initial_release_date":"2026-01-01T00:00:00Z","current_release_date":"2026-01-02T00:00:00Z"},"references":[{"url":"https://advisories.example.invalid/ACME-SA-2026-001"}]},
	  "vulnerabilities":[{
	    "cve":"CVE-2026-9001",
	    "title":"Fixture issue",
	    "cwe":{"id":"CWE-79","name":"XSS"},
	    "notes":[{"title":"Summary","text":"Patch now."}],
	    "scores":[{"cvss_v3":{"baseScore":9.8,"baseSeverity":"critical"}}],
	    "references":[{"url":"https://advisories.example.invalid/detail"}]
	  },{
	    "cve":"CVE-2026-9002",
	    "title":"Second issue"
	  }]
	}`
	items, revision, err := ParseCSAFAdvisories([]byte(doc), 100)
	if err != nil {
		t.Fatalf("ParseCSAFAdvisories: %v", err)
	}
	if len(items) != 2 || items[0].ExternalID != "CVE-2026-9001" || items[1].ExternalID != "CVE-2026-9002" {
		t.Fatalf("items = %+v", items)
	}
	if len(items[0].CWEs) != 1 || items[0].CWEs[0] != "CWE-79" || !strings.Contains(items[0].Notes, "Patch now") || !strings.Contains(items[0].Notes, "CRITICAL") {
		t.Fatalf("normalized item = %+v", items[0])
	}
	if items[0].EvidenceURL != "https://advisories.example.invalid/ACME-SA-2026-001" || len(items[0].RawSHA256) != 64 || revision != "2026-01-02T00:00:00Z" {
		t.Fatalf("evidence/raw/revision = %q %q %q", items[0].EvidenceURL, items[0].RawSHA256, revision)
	}
	if _, _, err := ParseCSAFAdvisories([]byte(`{"document":{"csaf_version":"1.0","tracking":{"id":"ACME-1"}}}`), 100); err == nil {
		t.Fatal("CSAF 1.0 accepted")
	}
	if _, _, err := ParseCSAFAdvisories([]byte(`{"document":{"csaf_version":"2.0","tracking":{"id":"ACME-1"}},"vulnerabilities":[]}`), 100); err == nil {
		t.Fatal("CSAF without vulnerabilities accepted")
	}
}

func TestOSVExportParserSupportsAdditionalEcosystemKeys(t *testing.T) {
	archive := fixtureZip(t, map[string]string{
		"GHSA-2222-3333-4444.json": `{"id":"GHSA-2222-3333-4444","modified":"2026-01-02T00:00:00Z","summary":"npm issue","affected":[{"package":{"ecosystem":"npm","name":"example"}}]}`,
	})
	for _, key := range []string{OSVNPMKey, OSVMavenKey, OSVRubyGemsKey, OSVNuGetKey, OSVComposerKey, OSVPubKey} {
		parser, ok, err := NewArchiveParserForSource(key, bytes.NewReader(archive), int64(len(archive)), 100)
		if err != nil || !ok || parser == nil {
			t.Fatalf("NewArchiveParserForSource(%s) ok=%v err=%v", key, ok, err)
		}
		item, ok, err := parser.Next()
		if err != nil || !ok || item.ExternalID != "GHSA-2222-3333-4444" {
			t.Fatalf("parser %s item=%+v ok=%v err=%v", key, item, ok, err)
		}
	}
}
