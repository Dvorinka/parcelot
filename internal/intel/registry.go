package intel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Redistribution classes understood by the license registry. A definition
// without a known class, license or attribution is rejected before a mirror
// can exist.
const (
	RedistributionGreen            = "green"
	RedistributionAttribution      = "attribution"
	RedistributionRestrictedReview = "restricted_review"
)

var (
	sourceKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,63}$`)
	unlicensedMarker = map[string]bool{
		"": true, "unlicensed": true, "unknown": true, "none": true,
		"n/a": true, "na": true, "tbd": true, "unset": true,
	}
)

// ValidateSourceDefinition enforces the license/provenance contract required
// before Parcelot mirrors any external source. It intentionally rejects
// unlicensed or unattributed definitions instead of defaulting to a guess.
func ValidateSourceDefinition(def SourceDefinition) error {
	key := strings.TrimSpace(def.Key)
	if !sourceKeyPattern.MatchString(key) {
		return fmt.Errorf("source definition key %q is invalid", def.Key)
	}
	if strings.TrimSpace(def.Name) == "" || strings.ContainsAny(def.Name, "\x00\r\n") {
		return fmt.Errorf("source %s has no valid name", key)
	}
	rawURL := strings.TrimSpace(def.UpstreamURL)
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return fmt.Errorf("source %s has invalid upstream URL", key)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("source %s upstream URL must use HTTP(S)", key)
	}
	if isBlockedIntelHost(parsed.Hostname()) {
		return fmt.Errorf("source %s upstream host is blocked", key)
	}
	license := strings.TrimSpace(def.License)
	if unlicensedMarker[strings.ToLower(license)] || strings.ContainsAny(license, "\x00\r\n") {
		return fmt.Errorf("source %s is unlicensed: an explicit license is required before mirroring", key)
	}
	if strings.TrimSpace(def.Attribution) == "" || strings.ContainsAny(def.Attribution, "\x00\r\n") {
		return fmt.Errorf("source %s is missing required attribution", key)
	}
	switch def.RedistributionClass {
	case RedistributionGreen, RedistributionAttribution, RedistributionRestrictedReview:
	default:
		return fmt.Errorf("source %s has unknown redistribution class %q", key, def.RedistributionClass)
	}
	if strings.TrimSpace(def.Owner) == "" || strings.ContainsAny(def.Owner, "\x00\r\n") {
		return fmt.Errorf("source %s is missing an owner", key)
	}
	if def.FreshnessSLOHours <= 0 || def.FreshnessSLOHours > 24*90 {
		return fmt.Errorf("source %s freshness SLO must be between 1 and %d hours", key, 24*90)
	}
	if strings.TrimSpace(def.Transformer) == "" {
		return fmt.Errorf("source %s is missing a transformer", key)
	}
	if def.NormalizationVersion <= 0 {
		return fmt.Errorf("source %s normalization version must be positive", key)
	}
	return nil
}

// ValidateDefinitions validates a whole registry and rejects duplicate keys.
func ValidateDefinitions(defs []SourceDefinition) error {
	seen := make(map[string]bool, len(defs))
	for _, def := range defs {
		if err := ValidateSourceDefinition(def); err != nil {
			return err
		}
		key := strings.TrimSpace(def.Key)
		if seen[key] {
			return fmt.Errorf("duplicate source definition key %q", key)
		}
		seen[key] = true
	}
	return nil
}

// EOLDefinition registers the endoflife.date lifecycle endpoint (or a
// customer-controlled override) so freshness and license metadata stay explicit.
func EOLDefinition(upstreamURL string) SourceDefinition {
	if strings.TrimSpace(upstreamURL) == "" {
		upstreamURL = "https://endoflife.date"
	}
	return SourceDefinition{
		Key: "eol", Name: "endoflife.date lifecycle data",
		UpstreamURL:         strings.TrimRight(strings.TrimSpace(upstreamURL), "/"),
		License:             "endoflife.date terms; preserve endoflife.date and upstream maintainer attribution",
		Attribution:         "endoflife.date (https://endoflife.date) and upstream product lifecycle maintainers",
		RedistributionClass: RedistributionRestrictedReview,
		Transformer:         "parcelot-eol", NormalizationVersion: 1,
		Owner: "endoflife.date / Parcelot maintainers", FreshnessSLOHours: 7 * 24,
	}
}

// ScorecardDefinition registers the optional OpenSSF Scorecard lookup source.
func ScorecardDefinition() SourceDefinition {
	return SourceDefinition{
		Key: "scorecard", Name: "OpenSSF Scorecard",
		UpstreamURL:         "https://api.securityscorecards.dev",
		License:             "OpenSSF Scorecard Apache-2.0; API results retain upstream attribution",
		Attribution:         "OpenSSF Scorecard (github.com/ossf/scorecard)",
		RedistributionClass: RedistributionAttribution,
		Transformer:         "parcelot-scorecard", NormalizationVersion: 1,
		Owner: "OpenSSF Scorecard / Parcelot maintainers", FreshnessSLOHours: 7 * 24,
	}
}

type csafProviderInput struct {
	Key                 string `json:"key"`
	Name                string `json:"name"`
	URL                 string `json:"url"`
	License             string `json:"license"`
	Attribution         string `json:"attribution"`
	RedistributionClass string `json:"redistribution_class"`
	FreshnessSLOHours   int    `json:"freshness_slo_hours"`
	Owner               string `json:"owner"`
}

type csafProviderConfig struct {
	Key                 string `json:"key"`
	Name                string `json:"name"`
	URL                 string `json:"url"`
	License             string `json:"license"`
	Attribution         string `json:"attribution"`
	RedistributionClass string `json:"redistribution_class"`
	FreshnessSLOHours   int    `json:"freshness_slo_hours"`
	Owner               string `json:"owner"`
}

// CSAFProviderDefinitions parses operator-configured CSAF provider feeds
// (PARCELOT_INTEL_CSAF_PROVIDERS). Every provider must name its license,
// attribution and redistribution class; unlicensed providers are rejected.
func CSAFProviderDefinitions(raw string) ([]SourceDefinition, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var inputs []csafProviderInput
	if strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&inputs); err != nil {
			return nil, fmt.Errorf("PARCELOT_INTEL_CSAF_PROVIDERS: %w", err)
		}
	} else {
		var byKey map[string]csafProviderConfig
		dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&byKey); err != nil {
			return nil, fmt.Errorf("PARCELOT_INTEL_CSAF_PROVIDERS: %w", err)
		}
		for key, cfg := range byKey {
			inputs = append(inputs, csafProviderInput{
				Key: key, Name: cfg.Name, URL: cfg.URL, License: cfg.License,
				Attribution: cfg.Attribution, RedistributionClass: cfg.RedistributionClass,
				FreshnessSLOHours: cfg.FreshnessSLOHours, Owner: cfg.Owner,
			})
		}
	}
	if len(inputs) == 0 || len(inputs) > 16 {
		return nil, fmt.Errorf("PARCELOT_INTEL_CSAF_PROVIDERS must configure 1-16 provider feeds")
	}
	out := make([]SourceDefinition, 0, len(inputs))
	seen := map[string]bool{}
	for i, in := range inputs {
		key := strings.ToLower(strings.TrimSpace(in.Key))
		if !strings.HasPrefix(key, "csaf-") {
			return nil, fmt.Errorf("PARCELOT_INTEL_CSAF_PROVIDERS[%d] key must start with csaf-", i)
		}
		if seen[key] {
			return nil, fmt.Errorf("PARCELOT_INTEL_CSAF_PROVIDERS has duplicate key %q", key)
		}
		seen[key] = true
		slo := in.FreshnessSLOHours
		if slo == 0 {
			slo = 24
		}
		owner := strings.TrimSpace(in.Owner)
		if owner == "" {
			owner = "CSAF provider / Parcelot maintainers"
		}
		name := strings.TrimSpace(in.Name)
		if name == "" {
			name = "CSAF provider " + strings.TrimPrefix(key, "csaf-")
		}
		def := SourceDefinition{
			Key: key, Name: name, UpstreamURL: strings.TrimSpace(in.URL),
			License: strings.TrimSpace(in.License), Attribution: strings.TrimSpace(in.Attribution),
			RedistributionClass: strings.ToLower(strings.TrimSpace(in.RedistributionClass)),
			Transformer:         CSAFTransformer, NormalizationVersion: 1,
			Owner: owner, FreshnessSLOHours: slo,
		}
		if err := ValidateSourceDefinition(def); err != nil {
			return nil, fmt.Errorf("PARCELOT_INTEL_CSAF_PROVIDERS[%d]: %w", i, err)
		}
		out = append(out, def)
	}
	return out, nil
}
