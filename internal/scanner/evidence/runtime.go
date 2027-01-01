package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	packageurl "github.com/package-url/packageurl-go"
)

// RuntimeObservation is the entire client-attested record retained for a
// matched finding. Unix seconds allow expiry comparisons without SQL casts.
type RuntimeObservation struct {
	Kind               string `json:"kind"`
	ObservedAt         int64  `json:"observed_at"`
	ExpiresAt          int64  `json:"expires_at"`
	StaticReachability string `json:"static_reachability"`
	StaticSource       string `json:"static_source"`
	StaticTier         string `json:"static_tier"`
}

func (r RuntimeObservation) ValidWindow(now time.Time) bool {
	return r.ObservedAt > 0 && r.ObservedAt <= now.Unix() && r.ExpiresAt > r.ObservedAt && r.ExpiresAt-r.ObservedAt <= 30*24*60*60
}

// DecodeRuntimeObservation rejects free-form details (including trace data)
// before retaining the reserved provenance key.
func DecodeRuntimeObservation(value any, purl string, now time.Time) (RuntimeObservation, error) {
	var r RuntimeObservation
	pkg, err := packageurl.FromString(purl)
	if err != nil || pkg.Version == "" {
		return r, errors.New("runtime observations require a versioned package URL")
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return r, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || !r.ValidWindow(now) ||
		(r.Kind != "module" && r.Kind != "function") ||
		r.StaticReachability == "" || !ValidReachability(r.StaticReachability) ||
		(r.StaticTier != "dependency" && r.StaticTier != "symbol" && r.StaticTier != "unknown") {
		return r, errors.New("invalid runtime observation")
	}
	switch r.StaticSource {
	case "", "govulncheck", "ast-go", "ast-js", "ast-py", "callgraph":
		return r, nil
	default:
		return r, errors.New("invalid static reachability source")
	}
}
