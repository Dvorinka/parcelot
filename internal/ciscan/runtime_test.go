package ciscan

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const sampleRuntime = `{"schema":"parcelot.runtime.v1","observed_at":"2026-12-01T10:00:00Z","expires_at":"2026-12-01T12:00:00Z","observations":[
 {"kind":"module","purl":"pkg:golang/example.org/lib@v1.0.0"},
 {"kind":"function","purl":"pkg:golang/example.org/lib@v1.0.0","vulnerability_id":"CVE-2026-4321"},
 {"kind":"module","purl":"pkg:npm/private-unmatched@1"}
]}`

// The fixture calls A. B has a statically possible call behind a disabled
// branch. C and D share the dependency but only use unrelated functions.
func TestPinnedReachabilityCorpus(t *testing.T) {
	root := t.TempDir()
	writeReachFile(t, root, "main.go", `package main
import "example.org/lib"
func main(){lib.A(); if enabled {lib.B()}}`)
	trace := []byte(`{"finding":{"osv":"GO-A","trace":[{"module":"example.org/lib","version":"v1.0.0","function":"A"}]}}
{"finding":{"osv":"GO-B","trace":[{"module":"example.org/lib","version":"v1.0.0","function":"B"}]}}
{"finding":{"osv":"GO-C","trace":[{"module":"example.org/lib","version":"v1.0.0","package":"example.org/lib"}]}}
{"finding":{"osv":"GO-D","trace":[{"module":"example.org/lib","version":"v1.0.0","package":"example.org/lib"}]}}`)
	var corpus []Finding
	for _, id := range []string{"GO-A", "GO-B", "GO-C", "GO-D"} {
		corpus = append(corpus, Finding{VulnerabilityID: id, PackageName: "example.org/lib", PackageVersion: "v1.0.0", Ecosystem: "golang", PackagePURL: "pkg:golang/example.org/lib@v1.0.0"})
	}
	corpus[0].Aliases = []string{"CVE-2026-4321"}
	check := func(tier string, wantFP int) {
		t.Helper()
		tp, fp := 0, 0
		for i, f := range corpus {
			if f.Reachability == "reachable" && f.ReachabilityTier == tier {
				if i == 0 {
					tp++
				} else {
					fp++
				}
			}
			if f.Suppressed {
				t.Fatal("reachability suppressed a finding")
			}
		}
		t.Logf("%s: true positive calls %d, false positive calls %d", tier, tp, fp)
		if tp != 1 || fp != wantFP {
			t.Fatalf("unexpected %s result: %+v", tier, corpus)
		}
	}
	AnnotateReachability(root, corpus, nil)
	check("dependency", 3)
	AnnotateReachability(root, corpus, trace)
	check("symbol", 1)
	now := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	if err := annotateRuntime(corpus, []byte(sampleRuntime), now); err != nil {
		t.Fatal(err)
	}
	check("runtime", 0)
	if corpus[1].ReachabilityTier != "symbol" || corpus[2].Reachability != "imported" || corpus[2].Called != nil || corpus[2].ReachabilityTier != "runtime" {
		t.Fatalf("module load changed call evidence: %+v", corpus)
	}
	raw, err := json.Marshal(corpus)
	if err != nil || strings.Contains(string(raw), "private-unmatched") {
		t.Fatalf("unmatched telemetry retained: %v", err)
	}
	AnnotateReachability("", corpus, nil)
	for _, f := range corpus {
		if f.Reachability != "unknown" || f.Called != nil || f.SourceProvenance != nil || f.ReachabilityTier != "dependency" {
			t.Fatalf("inherited prior evidence: %+v", f)
		}
	}
}

func TestRuntimeRejectsMalformedEvidenceAndIgnoresOtherVersions(t *testing.T) {
	now := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)
	for _, input := range []string{sampleRuntime + "{}", strings.Replace(sampleRuntime, "12:00", "11:00", 1), strings.Replace(sampleRuntime, "10:00", "11:05", 1), strings.Replace(sampleRuntime, "@v1.0.0", "", 1), strings.Replace(sampleRuntime, `"kind":"module"`, `"kind":"module","trace":"sensitive"`, 1), strings.Replace(sampleRuntime, "function", "module", 1)} {
		if err := annotateRuntime(nil, []byte(input), now); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("invalid input error = %v", err)
		}
	}
	f := []Finding{{VulnerabilityID: "CVE-2026-4321", PackagePURL: "pkg:golang/example.org/lib@v2.0.0", Reachability: "unreachable"}}
	if err := annotateRuntime(f, []byte(sampleRuntime), now); err != nil || f[0].Reachability != "unreachable" {
		t.Fatalf("other version: %v %+v", err, f)
	}
	if _, err := parseGovulncheck([]byte(`{"finding":{"osv":"GO-1"}}{`)); err == nil {
		t.Fatal("accepted truncated stream")
	}
}
