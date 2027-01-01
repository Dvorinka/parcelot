package ciscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	packageurl "github.com/package-url/packageurl-go"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

const runtimeSchema = "parcelot.runtime.v1"

type runtimeEvent struct {
	PURL            string `json:"purl"`
	Kind            string `json:"kind"`
	VulnerabilityID string `json:"vulnerability_id,omitempty"`
}

// Only the matching event class and time window leave the CI runner. Missing
// observations never establish that code is unreachable.
func annotateRuntime(findings []Finding, data []byte, now time.Time) error {
	var doc struct {
		Schema       string         `json:"schema"`
		ObservedAt   time.Time      `json:"observed_at"`
		ExpiresAt    time.Time      `json:"expires_at"`
		Observations []runtimeEvent `json:"observations"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil || dec.Decode(new(any)) != io.EOF || doc.Schema != runtimeSchema || doc.Observations == nil || len(doc.Observations) > 50000 {
		return errors.New("invalid parcelot.runtime.v1 document")
	}
	window := evidence.RuntimeObservation{ObservedAt: doc.ObservedAt.Unix(), ExpiresAt: doc.ExpiresAt.Unix()}
	if !window.ValidWindow(now) || window.ExpiresAt <= now.Unix() {
		return errors.New("runtime evidence expired or outside the permitted 30-day observation window")
	}
	seen := make(map[runtimeEvent]bool, len(doc.Observations))
	for _, ev := range doc.Observations {
		pkg, err := packageurl.FromString(ev.PURL)
		module := ev.Kind == "module" && ev.VulnerabilityID == ""
		call := ev.Kind == "function" && strings.TrimSpace(ev.VulnerabilityID) != "" && len(ev.VulnerabilityID) <= 256
		if err != nil || pkg.Version == "" || len(ev.PURL) > 2048 || (!module && !call) {
			return errors.New("runtime observations require a versioned purl and an advisory ID only for function calls")
		}
		seen[ev] = true
	}
	for i := range findings {
		f := &findings[i]
		r := window
		r.StaticReachability, r.StaticSource, r.StaticTier = f.Reachability, f.ReachabilitySource, f.ReachabilityTier
		called := seen[runtimeEvent{f.PackagePURL, "function", f.VulnerabilityID}]
		for _, alias := range f.Aliases {
			called = called || seen[runtimeEvent{f.PackagePURL, "function", alias}]
		}
		switch {
		case called:
			r.Kind = "function"
			setReachability(f, evidence.ReachabilityReachable, "runtime")
		case seen[runtimeEvent{PURL: f.PackagePURL, Kind: "module"}] && f.Reachability != evidence.ReachabilityReachable:
			r.Kind = "module"
			setReachability(f, evidence.ReachabilityImported, "runtime")
		default:
			continue
		}
		f.ReachabilityTier = "runtime"
		f.SourceProvenance = map[string]any{"runtime_observation": r}
	}
	return nil
}
