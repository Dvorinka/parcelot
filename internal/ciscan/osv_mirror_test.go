package ciscan

import (
	"encoding/json"
	"testing"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

func TestFindingsFromOSVRecordsDeclaredVersionsOnly(t *testing.T) {
	raw := []byte(`{
		"id": "GHSA-test-1",
		"modified": "2026-01-01T00:00:00Z",
		"summary": "Test advisory",
		"aliases": ["CVE-2026-0001"],
		"database_specific": {"severity": "HIGH"},
		"affected": [{
			"package": {"name": "lodash", "ecosystem": "npm"},
			"versions": ["4.17.20"]
		}]
	}`)
	withdrawn := []byte(`{
		"id": "GHSA-test-2",
		"withdrawn": "2026-02-01T00:00:00Z",
		"database_specific": {"severity": "CRITICAL"},
		"affected": [{
			"package": {"name": "lodash", "ecosystem": "npm"},
			"versions": ["4.17.20"]
		}]
	}`)
	pkg := Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}
	findings, err := FindingsFromOSVRecords([][]byte{raw, withdrawn}, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want exactly the non-withdrawn declared-version record", findings)
	}
	f := findings[0]
	if f.VulnerabilityID != "GHSA-test-1" || f.Severity != "HIGH" || f.RangeEvaluation != evidence.RangeConfirmedDeclaredVersion {
		t.Fatalf("finding = %+v", f)
	}
	// A version the record does not declare yields no finding.
	if got, err := FindingsFromOSVRecords([][]byte{raw}, Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21"}); err != nil || len(got) != 0 {
		t.Fatalf("undeclared version findings = %+v, %v", got, err)
	}
}

func TestFindingsFromOSVRecordsSkipsNotAffectedRange(t *testing.T) {
	// The local mirror indexes records by package name, so emitting records
	// Parcelot's independent range check refutes would turn every historical
	// advisory into a finding. The API path preserves OSV's asserted match as
	// not_affected evidence; both paths agree it is not an active finding.
	raw := []byte(`{
		"id": "GHSA-fjhj-hvgg-j937",
		"summary": "Retired base module range",
		"database_specific": {"severity": "MEDIUM"},
		"affected": [{
			"package": {"name": "example.com/mod", "ecosystem": "Go"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0-RC1"}]}],
			"database_specific": {"last_known_affected_version_range": "< 1.3.0"}
		}]
	}`)
	pkg := Package{Ecosystem: "golang", Name: "example.com/mod", Version: "v1.48.0", PURL: "pkg:golang/example.com/mod@v1.48.0"}
	verdict := evaluateOSVRecordsPremise(t, raw, pkg)
	if verdict != evidence.RangeNotAffectedSemver {
		t.Fatalf("premise verdict = %s, want %s", verdict, evidence.RangeNotAffectedSemver)
	}
	findings, err := FindingsFromOSVRecords([][]byte{raw}, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("not-affected range record produced findings: %+v", findings)
	}
}

func evaluateOSVRecordsPremise(t *testing.T, raw []byte, pkg Package) string {
	t.Helper()
	var rec osvVulnRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	_, verdict := evaluateOSVAffected(rec, pkg)
	return verdict
}
