package ingest

import (
	"encoding/json"
	"strings"
	"testing"
)

const fixtureSemgrepSARIF = `{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {
      "name": "Semgrep OSS",
      "version": "1.95.0",
      "rules": [{"id": "go.lang.security.audit.unsafe-exec", "name": "unsafe-exec", "shortDescription": {"text": "Unsafe exec command"}, "properties": {"security-severity": "8.1"}}]
    }},
    "results": [{
      "ruleId": "go.lang.security.audit.unsafe-exec",
      "level": "warning",
      "message": {"text": "Command built from user input reaches exec.Command"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "cmd/server/main.go"}, "region": {"startLine": 42, "endLine": 44, "startColumn": 3, "endColumn": 19}}}],
      "partialFingerprints": {"primaryLocationLineHash": "abc123"}
    }, {
      "ruleId": "go.lang.security.audit.unsafe-exec",
      "level": "warning",
      "message": {"text": "duplicate copy"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "cmd/server/main.go"}, "region": {"startLine": 42, "endLine": 44}}}],
      "partialFingerprints": {"primaryLocationLineHash": "abc123"}
    }]
  }]
}`

func TestParseSARIFNormalizesLocationsRulesSeverityAndDedupe(t *testing.T) {
	doc, err := ParseSARIF([]byte(fixtureSemgrepSARIF))
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if doc.SourceFormat != "sarif" || doc.RawSchema != "sarif-2.1.0" || doc.EngineName != "Semgrep OSS" || doc.EngineVersion != "1.95.0" {
		t.Fatalf("document = %+v", doc)
	}
	if len(doc.Findings) != 1 {
		t.Fatalf("findings = %d, want duplicate collapsed to 1", len(doc.Findings))
	}
	f := doc.Findings[0]
	if f.RuleID != "go.lang.security.audit.unsafe-exec" || f.Title != "Unsafe exec command" || f.Severity != "HIGH" {
		t.Fatalf("finding = %+v", f)
	}
	if f.SourcePath != "cmd/server/main.go" || f.StartLine != 42 || f.EndLine != 44 || f.StartColumn != 3 || f.EndColumn != 19 {
		t.Fatalf("location = %+v", f)
	}
	if len(f.DedupeKey) != 64 || f.Evidence["message"] == "" || f.Evidence["fingerprint"] != "abc123" {
		t.Fatalf("dedupe/evidence = %+v", f)
	}
	if len(doc.Warnings) == 0 {
		t.Fatal("expected duplicate-collapse warning")
	}
}

func TestParseSARIFRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"bad json", `{`},
		{"wrong version", `{"version":"2.0.0","runs":[]}`},
		{"no runs", `{"version":"2.1.0","runs":[]}`},
		{"missing driver", `{"version":"2.1.0","runs":[{"tool":{"driver":{}},"results":[]}]}`},
		{"missing rule", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"message":{"text":"m"}}]}]}`},
		{"traversal", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"../etc/passwd"}}}]}]}]}`},
		{"trailing", `{"version":"2.1.0","runs":[]} {}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSARIF([]byte(tc.raw)); err == nil {
				t.Fatalf("invalid SARIF accepted: %s", tc.raw)
			}
		})
	}
}

func TestParseGenericFindings(t *testing.T) {
	raw := `{
	  "schema":"parcelot.findings.v1",
	  "engine":{"name":"fixture-sast","version":"1.2.3"},
	  "findings":[
	    {"rule_id":"RULE-1","title":"Hardcoded password","severity":"high","message":"remove password","source_path":"src/app.py","start_line":7,"evidence":{"snippet":"password = ***"}},
	    {"rule_id":"RULE-1","title":"Hardcoded password","severity":"high","message":"remove password","source_path":"src/app.py","start_line":7}
	  ]
	}`
	doc, err := ParseGeneric([]byte(raw))
	if err != nil {
		t.Fatalf("ParseGeneric: %v", err)
	}
	if doc.EngineName != "fixture-sast" || doc.EngineVersion != "1.2.3" || len(doc.Findings) != 1 {
		t.Fatalf("doc = %+v", doc)
	}
	f := doc.Findings[0]
	if f.RuleID != "RULE-1" || f.Severity != "HIGH" || f.SourcePath != "src/app.py" || f.StartLine != 7 || f.Evidence["snippet"] != "password = ***" {
		t.Fatalf("finding = %+v", f)
	}
	for _, bad := range []string{
		`{"schema":"wrong","engine":{"name":"x"},"findings":[{"rule_id":"r"}]}`,
		`{"schema":"parcelot.findings.v1","engine":{"name":""},"findings":[{"rule_id":"r"}]}`,
		`{"schema":"parcelot.findings.v1","engine":{"name":"x"},"findings":[]}`,
		`{"schema":"parcelot.findings.v1","engine":{"name":"x"},"findings":[{"rule_id":"r","source_path":"/abs"}]}`,
	} {
		if _, err := ParseGeneric([]byte(bad)); err == nil {
			t.Fatalf("invalid generic findings accepted: %s", bad)
		}
	}
}

func TestParseCSAFAndOpenVEX(t *testing.T) {
	csaf := `{
	  "document":{"csaf_version":"2.0","title":"Fixture advisory","publisher":{"name":"Parcelot"}},
	  "product_tree":{"branches":[{"category":"vendor","name":"Example","branches":[{"category":"product_name","name":"app","product":{"product_id":"CSAFPID-1","name":"app","product_identification_helper":{"purl":"pkg:npm/example@1.0.0"}}}]}]},
	  "vulnerabilities":[{"cve":"CVE-2026-9001","title":"Fixture bug","notes":[{"text":"affected app"}],"product_status":{"known_affected":["CSAFPID-1"]},"scores":[{"products":["CSAFPID-1"],"cvss_v3":{"baseScore":9.8,"baseSeverity":"critical"}}]}]
	}`
	doc, err := ParseCSAF([]byte(csaf))
	if err != nil {
		t.Fatalf("ParseCSAF: %v", err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].RuleID != "CVE-2026-9001" || doc.Findings[0].Severity != "CRITICAL" || doc.Findings[0].Properties["package_purl"] != "pkg:npm/example@1.0.0" {
		t.Fatalf("CSAF doc = %+v", doc)
	}
	if _, err := ParseCSAF([]byte(`{"document":{"csaf_version":"1.0"}}`)); err == nil {
		t.Fatal("invalid CSAF version accepted")
	}

	vex := `{
	  "@context":"https://openvex.dev/ns/v0.2.0","version":1,
	  "statements":[{"vulnerability":{"name":"CVE-2026-9001"},"products":[{"subcomponents":[{"@id":"pkg:npm/example@1.0.0","identifiers":{"purl":"pkg:npm/example@1.0.0","source_path":"package-lock.json"}}]}],"status":"not_affected","justification":"vulnerable_code_not_present","status_notes":"fixture"}]
	}`
	stmts, err := ParseOpenVEX([]byte(vex))
	if err != nil {
		t.Fatalf("ParseOpenVEX: %v", err)
	}
	if len(stmts) != 1 || stmts[0].State != "not_affected" || stmts[0].SourcePath != "package-lock.json" {
		t.Fatalf("VEX statements = %+v", stmts)
	}
	badVEX := strings.Replace(vex, `"vulnerable_code_not_present"`, `"made_up"`, 1)
	if _, err := ParseOpenVEX([]byte(badVEX)); err == nil {
		t.Fatal("unsupported VEX justification accepted")
	}
	if _, err := ParseOpenVEX([]byte(`{"@context":"wrong","version":1,"statements":[]}`)); err == nil {
		t.Fatal("wrong OpenVEX context accepted")
	}
}

func TestNormalizedJSONRoundTrip(t *testing.T) {
	doc, err := ParseSARIF([]byte(fixtureSemgrepSARIF))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := NormalizedJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded["schema"] != NormalizedSchema || decoded["source_format"] != "sarif" {
		t.Fatalf("normalized JSON = %s err=%v", raw, err)
	}
	if len(Digest(raw)) != 64 {
		t.Fatal("digest length wrong")
	}
}

func TestSARIFMultiRunPreservesVersionsAndImages(t *testing.T) {
	raw := []byte(`{"version":"2.1.0","runs":[
		{"tool":{"driver":{"name":"scan","version":"1"}},"results":[
			{"ruleId":"A","fingerprints":{"z":"last","a":"first"},"properties":{"image_digest":"one"}},
			{"ruleId":"A","fingerprints":{"a":"first","z":"last"},"properties":{"image_digest":"two"}}]},
		{"tool":{"driver":{"name":"scan","version":"2"}},"results":[
			{"ruleId":"A","fingerprints":{"a":"first","z":"last"},"properties":{"image_digest":"one"}}]}
	]}`)
	doc, err := ParseSARIF(raw)
	if err != nil {
		t.Fatal(err)
	}
	if doc.EngineName != "multi-engine-sarif" || doc.EngineVersion != "2.1.0" || len(doc.Findings) != 3 {
		t.Fatalf("unexpected multi-run result: %+v", doc)
	}
	for i, f := range doc.Findings {
		if f.EngineName != "scan" || f.EngineVersion != []string{"1", "1", "2"}[i] || f.Evidence["fingerprint"] != "first" {
			t.Fatalf("run metadata or fingerprint changed: %+v", f)
		}
	}
}
