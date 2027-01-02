package pqc

import (
	"sort"
	"time"
)

// StandardWatchItem tracks a post-quantum standard or regulatory milestone.
type StandardWatchItem struct {
	StandardID    string    `json:"standard_id"`
	Title         string    `json:"title"`
	Authority     string    `json:"authority"`
	Status        string    `json:"status"`
	EffectiveYear int       `json:"effective_year"`
	Summary       string    `json:"summary"`
	SourceURL     string    `json:"source_url"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// DefaultStandardsWatch returns the offline built-in reference watch list.
func DefaultStandardsWatch() []StandardWatchItem {
	return []StandardWatchItem{
		{
			StandardID:    "NIST-FIPS-203",
			Title:         "ML-KEM (Module-Lattice-Based KEM)",
			Authority:     "NIST",
			Status:        "finalized",
			EffectiveYear: 2024,
			Summary:       "Primary post-quantum key encapsulation mechanism; implemented natively via Go crypto/mlkem.",
			SourceURL:     "https://csrc.nist.gov/pubs/fips/203/final",
		},
		{
			StandardID:    "NIST-FIPS-204",
			Title:         "ML-DSA (Module-Lattice-Based Signatures)",
			Authority:     "NIST",
			Status:        "finalized",
			EffectiveYear: 2024,
			Summary:       "Primary post-quantum digital signature standard; supported via pluggable pqc.PQCSigner in parcelot.hybridsig.v1.",
			SourceURL:     "https://csrc.nist.gov/pubs/fips/204/final",
		},
		{
			StandardID:    "NIST-FIPS-205",
			Title:         "SLH-DSA (Stateless Hash-Based Signatures)",
			Authority:     "NIST",
			Status:        "finalized",
			EffectiveYear: 2024,
			Summary:       "Conservative hash-based fallback signature standard for long-lived roots and firmware.",
			SourceURL:     "https://csrc.nist.gov/pubs/fips/205/final",
		},
		{
			StandardID:    "IETF-HYBRID-TLS",
			Title:         "Hybrid TLS 1.3 X25519MLKEM768",
			Authority:     "IETF TLS WG",
			Status:        "deployed",
			EffectiveYear: 2025,
			Summary:       "Default Parcelot outbound TLS curve preference via internal/egress and ProbeTLS verification.",
			SourceURL:     "https://datatracker.ietf.org/wg/tls/documents/",
		},
		{
			StandardID:    "CNSA-2.0",
			Title:         "Commercial National Security Algorithm Suite 2.0",
			Authority:     "NSA",
			Status:        "transitioning",
			EffectiveYear: 2030,
			Summary:       "Mandates 256-bit symmetric keys and CNSA 2.0 PQC transitions for national security systems.",
			SourceURL:     "https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/",
		},
		{
			StandardID:    "BSI-TR-02102",
			Title:         "BSI Cryptographic Mechanisms Recommendations",
			Authority:     "BSI",
			Status:        "active",
			EffectiveYear: 2031,
			Summary:       "Recommends hybrid classical + PQC schemes for key agreement and strict minimum key strengths.",
			SourceURL:     "https://www.bsi.bund.de/",
		},
	}
}

// MergeStandardsWatch overlays org-persisted items onto DefaultStandardsWatch deterministically.
func MergeStandardsWatch(overrides []StandardWatchItem) []StandardWatchItem {
	byID := map[string]StandardWatchItem{}
	for _, item := range DefaultStandardsWatch() {
		byID[item.StandardID] = item
	}
	for _, item := range overrides {
		if item.StandardID != "" {
			byID[item.StandardID] = item
		}
	}
	keys := make([]string, 0, len(byID))
	for k := range byID {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]StandardWatchItem, 0, len(keys))
	for _, k := range keys {
		out = append(out, byID[k])
	}
	return out
}
