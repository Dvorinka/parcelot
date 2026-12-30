package ciscan

import (
	"encoding/json"
	"testing"
)

func TestEvaluateOSVAffectedHonorsLastKnownAffectedVersionRange(t *testing.T) {
	raw := []byte(`{
		"id":"GHSA-fjhj-hvgg-j937",
		"affected":[{
			"package":{"name":"go.opentelemetry.io/otel/exporters/otlp/otlptrace","ecosystem":"Go"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0-RC1"}]}],
			"database_specific":{"last_known_affected_version_range":"< 1.3.0"}
		}]
	}`)
	var rec osvVulnRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	pkg := Package{Name: "go.opentelemetry.io/otel/exporters/otlp/otlptrace", Version: "v1.48.0", Ecosystem: "Go"}
	ranges, verdict := evaluateOSVAffected(rec, pkg)
	if verdict != "not_affected_semver_range" {
		t.Fatalf("v1.48.0 verdict = %s, want not_affected_semver_range; ranges=%+v", verdict, ranges)
	}
	if len(ranges) != 1 || len(ranges[0].Events) != 1 {
		t.Fatalf("stored range evidence changed: %+v", ranges)
	}
	pkg.Version = "v1.2.0"
	if _, verdict := evaluateOSVAffected(rec, pkg); verdict != "confirmed_semver_range" {
		t.Fatalf("v1.2.0 verdict = %s, want confirmed_semver_range", verdict)
	}
}
