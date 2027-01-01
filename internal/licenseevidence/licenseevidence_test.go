package licenseevidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeLicenseEvidenceStatesAndObligations(t *testing.T) {
	cases := []struct {
		raw        string
		category   string
		risk       string
		review     string
		needsLegal bool
	}{
		{"MIT", CategoryPermissive, RiskLow, ReviewNotRequired, false},
		{"Apache License 2.0", CategoryPermissive, RiskLow, ReviewNotRequired, false},
		{"MIT OR Apache-2.0", CategoryPermissive, RiskLow, ReviewNotRequired, false},
		{"MIT AND GPL-3.0-only", CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, true},
		{"AGPL-3.0-only", CategoryNetworkCopyleft, RiskHigh, ReviewNeedsLegal, true},
		{"MPL-2.0", CategoryWeakCopyleft, RiskMedium, ReviewRecommended, false},
		{"LicenseRef-Custom", CategoryProprietary, RiskHigh, ReviewNeedsLegal, true},
		{"SomethingWeird-1.0", CategoryUnknown, RiskUnknown, ReviewNeedsLegal, true},
		{"", CategoryUnknown, RiskUnknown, ReviewUnknown, true},
		{"GPL-2.0-only WITH Classpath-exception-2.0 OR MIT", CategoryStrongCopyleft, RiskHigh, ReviewNeedsLegal, true},
	}
	for _, tc := range cases {
		ev := Analyze(tc.raw)
		if ev.Schema != Schema || ev.Notice == "" || ev.Rationale == "" {
			t.Fatalf("Analyze(%q) missing schema/notice/rationale: %+v", tc.raw, ev)
		}
		if ev.Category != tc.category || ev.Risk != tc.risk || ev.LegalReview != tc.review || ev.NeedsLegalReview != tc.needsLegal {
			t.Errorf("Analyze(%q) = category=%s risk=%s review=%s needs=%v; want %s/%s/%s/%v (%+v)",
				tc.raw, ev.Category, ev.Risk, ev.LegalReview, ev.NeedsLegalReview, tc.category, tc.risk, tc.review, tc.needsLegal, ev)
		}
		if !strings.Contains(ev.Rationale, "not legal advice") {
			t.Errorf("Analyze(%q) rationale must state not legal advice: %q", tc.raw, ev.Rationale)
		}
	}
	mit := Analyze("MIT")
	if len(mit.Obligations) == 0 || !strings.Contains(strings.Join(mit.Obligations, " "), "copyright") {
		t.Fatalf("MIT obligations = %v", mit.Obligations)
	}
	gpl := Analyze("GPL-3.0-only")
	if !strings.Contains(strings.Join(gpl.Obligations, " "), "source code") {
		t.Fatalf("GPL obligations = %v", gpl.Obligations)
	}
}

func TestRecordedScanCodeAndORTAdapters(t *testing.T) {
	scanRaw, err := os.ReadFile(filepath.Join("testdata", "scancode.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := ParseScanCode(scanRaw)
	if err != nil {
		t.Fatalf("ParseScanCode: %v", err)
	}
	if len(files) != 2 || files[0].Path != "src/app.js" || files[0].Evidence.Source != "scancode" ||
		files[0].Evidence.Category != CategoryPermissive || files[1].Evidence.Category != CategoryStrongCopyleft ||
		files[1].Evidence.LegalReview != ReviewNeedsLegal {
		t.Fatalf("scancode files = %+v", files)
	}
	ortRaw, err := os.ReadFile(filepath.Join("testdata", "ort.json"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs, err := ParseORT(ortRaw)
	if err != nil {
		t.Fatalf("ParseORT: %v", err)
	}
	if len(pkgs) != 2 || pkgs[0].PackageID != "npm:example@1.0.0" || pkgs[0].Evidence.Source != "ort" ||
		pkgs[0].Evidence.Category != CategoryPermissive || pkgs[1].PackageID != "npm:copyleft@2.0.0" ||
		pkgs[1].Evidence.Category != CategoryNetworkCopyleft {
		t.Fatalf("ort packages = %+v", pkgs)
	}
	// Rejects traversal paths and malformed/empty documents.
	if _, err := ParseScanCode([]byte(`{"files":[{"path":"../escape","detected_license_expression_spdx":"MIT"}]}`)); err == nil {
		t.Fatal("scancode traversal path accepted")
	}
	if _, err := ParseORT([]byte(`{"packages":[]}`)); err == nil {
		t.Fatal("empty ORT accepted")
	}
	if _, err := ParseScanCode([]byte(`not-json`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}
