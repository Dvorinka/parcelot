// Package pac implements declarative parcelot.policy.v1 policy-as-code
// evaluation (JSON/YAML) and Kubernetes AdmissionReview v1 deploy gating.
package pac

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

const SchemaVersion = "parcelot.policy.v1"

// Exemption grants a time-bound waiver for a workload or image digest.
type Exemption struct {
	ID        string    `json:"id" yaml:"id"`
	Target    string    `json:"target" yaml:"target"`
	Reason    string    `json:"reason" yaml:"reason"`
	ExpiresAt time.Time `json:"expires_at" yaml:"expires_at"`
}

// Bundle declares declarative deploy/CI policy rules.
type Bundle struct {
	Schema                    string      `json:"schema" yaml:"schema"`
	Name                      string      `json:"name" yaml:"name"`
	FailMode                  string      `json:"fail_mode" yaml:"fail_mode"` // fail_closed | fail_open
	BlockReachableKEV         bool        `json:"block_reachable_kev" yaml:"block_reachable_kev"`
	RequireSBOM               bool        `json:"require_sbom" yaml:"require_sbom"`
	RequireVerifiedProvenance bool        `json:"require_verified_provenance" yaml:"require_verified_provenance"`
	MaxCritical               *int        `json:"max_critical,omitempty" yaml:"max_critical,omitempty"`
	MaxHigh                   *int        `json:"max_high,omitempty" yaml:"max_high,omitempty"`
	Exemptions                []Exemption `json:"exemptions,omitempty" yaml:"exemptions,omitempty"`
}

// WorkloadFacts holds evidence facts gathered for a workload or simulation target.
type WorkloadFacts struct {
	ClusterName        string   `json:"cluster_name"`
	Namespace          string   `json:"namespace"`
	WorkloadName       string   `json:"workload_name"`
	ImageDigests       []string `json:"image_digests"`
	HasSBOM            bool     `json:"has_sbom"`
	VerifiedProvenance bool     `json:"verified_provenance"`
	ReachableKEVCount  int      `json:"reachable_kev_count"`
	CriticalCount      int      `json:"critical_count"`
	HighCount          int      `json:"high_count"`
}

// Decision is the deterministic policy evaluation result.
type Decision struct {
	Allowed     bool     `json:"allowed"`
	FailMode    string   `json:"fail_mode"`
	Reasons     []string `json:"reasons"`
	ExemptionID string   `json:"exemption_id,omitempty"`
}

// ParseBundle parses a JSON or YAML parcelot.policy.v1 bundle strictly.
func ParseBundle(format string, raw []byte) (Bundle, error) {
	var b Bundle
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "yaml", "yml":
		jsonBytes, err := yaml.YAMLToJSON(raw)
		if err != nil {
			return Bundle{}, fmt.Errorf("invalid policy YAML: %w", err)
		}
		if err := json.Unmarshal(jsonBytes, &b); err != nil {
			return Bundle{}, fmt.Errorf("invalid policy structure: %w", err)
		}
	default:
		if err := json.Unmarshal(raw, &b); err != nil {
			return Bundle{}, fmt.Errorf("invalid policy JSON: %w", err)
		}
	}
	if b.Schema == "" {
		b.Schema = SchemaVersion
	}
	if b.Schema != SchemaVersion {
		return Bundle{}, fmt.Errorf("unsupported policy schema %q", b.Schema)
	}
	if b.FailMode == "" {
		b.FailMode = "fail_closed"
	}
	if b.FailMode != "fail_closed" && b.FailMode != "fail_open" {
		return Bundle{}, fmt.Errorf("fail_mode must be fail_closed or fail_open")
	}
	return b, nil
}

// Evaluate checks facts against bundle rules and active non-expired exemptions.
func Evaluate(b Bundle, facts WorkloadFacts, now time.Time) Decision {
	for _, ex := range b.Exemptions {
		if ex.ExpiresAt.After(now) && (ex.Target == facts.WorkloadName || ex.Target == facts.Namespace+"/"+facts.WorkloadName) {
			return Decision{
				Allowed:     true,
				FailMode:    b.FailMode,
				Reasons:     []string{"allowed by active exemption " + ex.ID + ": " + ex.Reason},
				ExemptionID: ex.ID,
			}
		}
	}
	reasons := []string{}
	if b.RequireSBOM && !facts.HasSBOM {
		reasons = append(reasons, "missing required SBOM artifact")
	}
	if b.RequireVerifiedProvenance && !facts.VerifiedProvenance {
		reasons = append(reasons, "missing verified provenance attestation")
	}
	if b.BlockReachableKEV && facts.ReachableKEVCount > 0 {
		reasons = append(reasons, fmt.Sprintf("%d reachable KEV findings exceed block_reachable_kev policy", facts.ReachableKEVCount))
	}
	if b.MaxCritical != nil && facts.CriticalCount > *b.MaxCritical {
		reasons = append(reasons, fmt.Sprintf("%d critical findings exceed max_critical (%d)", facts.CriticalCount, *b.MaxCritical))
	}
	if b.MaxHigh != nil && facts.HighCount > *b.MaxHigh {
		reasons = append(reasons, fmt.Sprintf("%d high findings exceed max_high (%d)", facts.HighCount, *b.MaxHigh))
	}
	return Decision{
		Allowed:  len(reasons) == 0,
		FailMode: b.FailMode,
		Reasons:  reasons,
	}
}
