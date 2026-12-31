// Package shieldpolicy defines Parcelot's org-level install-gate policy,
// environment profiles, signal-to-policy mapping and pure decision evaluation.
package shieldpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dvorinka/parcelot/internal/risk"
)

const Schema = "parcelot.shield.policy.v1"

const (
	DecisionAllow = "allow"
	DecisionWarn  = "warn"
	DecisionBlock = "block"

	EnvAll  = "all"
	EnvDev  = "dev"
	EnvCI   = "ci"
	EnvProd = "prod"
)

// Profile overrides base policy fields for one environment.
type Profile struct {
	Allow        []string          `json:"allow,omitempty"`
	Block        []string          `json:"block,omitempty"`
	Warn         []string          `json:"warn,omitempty"`
	SignalPolicy map[string]string `json:"signal_policy,omitempty"`
	FailOpen     *bool             `json:"fail_open,omitempty"`
}

// Policy is the org-level shield policy document.
type Policy struct {
	Schema       string             `json:"schema"`
	Allow        []string           `json:"allow"`
	Block        []string           `json:"block"`
	Warn         []string           `json:"warn"`
	SignalPolicy map[string]string  `json:"signal_policy"`
	Profiles     map[string]Profile `json:"profiles,omitempty"`
	FailOpen     bool               `json:"fail_open"`
}

// DefaultPolicy derives signal-policy defaults from the P22-01 risk registry.
func DefaultPolicy() Policy {
	mapping := map[string]string{}
	for _, def := range risk.Registry() {
		switch def.ID {
		case "pkg.malware.feed", "pkg.dependency-confusion.indicator":
			mapping[def.ID] = DecisionBlock
		default:
			mapping[def.ID] = DecisionWarn
		}
	}
	return Policy{
		Schema: Schema, Allow: []string{}, Block: []string{}, Warn: []string{},
		SignalPolicy: mapping, Profiles: map[string]Profile{}, FailOpen: false,
	}
}

// NormalizeEnvironment maps aliases onto all/dev/ci/prod. Empty defaults to dev.
func NormalizeEnvironment(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "dev", "development", "local":
		return EnvDev, nil
	case "ci", "test", "testing":
		return EnvCI, nil
	case "prod", "production":
		return EnvProd, nil
	case "all":
		return EnvAll, nil
	default:
		return "", fmt.Errorf("environment %q must be dev, ci, prod or all", raw)
	}
}

// Normalize validates, trims and fills defaults in place.
func (p *Policy) Normalize() error {
	if strings.TrimSpace(p.Schema) == "" {
		p.Schema = Schema
	}
	if p.Schema != Schema {
		return fmt.Errorf("unsupported shield policy schema %q", p.Schema)
	}
	if p.Allow == nil {
		p.Allow = []string{}
	}
	if p.Block == nil {
		p.Block = []string{}
	}
	if p.Warn == nil {
		p.Warn = []string{}
	}
	if p.SignalPolicy == nil {
		p.SignalPolicy = map[string]string{}
	}
	normalizedSignals := map[string]string{}
	for id, effect := range p.SignalPolicy {
		id = strings.TrimSpace(id)
		effect = strings.ToLower(strings.TrimSpace(effect))
		if _, ok := risk.LookupDefinition(id); !ok {
			return fmt.Errorf("signal_policy contains unknown risk signal %q", id)
		}
		if effect != DecisionAllow && effect != DecisionWarn && effect != DecisionBlock {
			return fmt.Errorf("signal_policy[%q] must be allow, warn or block", id)
		}
		normalizedSignals[id] = effect
	}
	p.SignalPolicy = normalizedSignals
	if p.Profiles == nil {
		p.Profiles = map[string]Profile{}
	}
	normalizedProfiles := map[string]Profile{}
	for rawEnv, profile := range p.Profiles {
		env, err := NormalizeEnvironment(rawEnv)
		if err != nil || env == EnvAll {
			return fmt.Errorf("profiles key %q must be dev, ci or prod", rawEnv)
		}
		if profile.Allow == nil {
			profile.Allow = []string{}
		}
		if profile.Block == nil {
			profile.Block = []string{}
		}
		if profile.Warn == nil {
			profile.Warn = []string{}
		}
		signals := map[string]string{}
		for id, effect := range profile.SignalPolicy {
			id = strings.TrimSpace(id)
			effect = strings.ToLower(strings.TrimSpace(effect))
			if _, ok := risk.LookupDefinition(id); !ok {
				return fmt.Errorf("profiles.%s.signal_policy contains unknown signal %q", env, id)
			}
			if effect != DecisionAllow && effect != DecisionWarn && effect != DecisionBlock {
				return fmt.Errorf("profiles.%s.signal_policy[%q] must be allow, warn or block", env, id)
			}
			signals[id] = effect
		}
		profile.SignalPolicy = signals
		normalizedProfiles[env] = profile
	}
	p.Profiles = normalizedProfiles
	if len(p.Allow) > 512 || len(p.Block) > 512 || len(p.Warn) > 512 {
		return errors.New("shield policy lists exceed 512 entries")
	}
	for _, list := range [][]string{p.Allow, p.Block, p.Warn} {
		for _, value := range list {
			if len(strings.TrimSpace(value)) == 0 || len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
				return errors.New("shield policy list values must be 1-512 single-line characters")
			}
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(raw) > 64<<10 {
		return errors.New("shield policy exceeds 64 KiB")
	}
	return nil
}

// Parse strictly decodes, normalizes and validates a policy document.
func Parse(raw []byte) (Policy, error) {
	var policy Policy
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return Policy{}, fmt.Errorf("decode shield policy: %w", err)
	}
	if err := policy.Normalize(); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

// Signal is a risk signal supplied to the pure evaluator.
type Signal struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Explanation string `json:"explanation"`
}

// Exception is an approved scoped exception as seen by the evaluator.
type Exception struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id,omitempty"`
	Ecosystem   string    `json:"ecosystem,omitempty"`
	PackageName string    `json:"package_name"`
	Version     string    `json:"version,omitempty"`
	Environment string    `json:"environment"`
	SignalID    string    `json:"signal_id,omitempty"`
	Effect      string    `json:"effect"`
	Status      string    `json:"status"`
	RequestedBy string    `json:"requested_by,omitempty"`
	ApprovedBy  string    `json:"approved_by,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	Reason      string    `json:"reason,omitempty"`
}

// Package identifies one install target.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
}

// Decision is the deterministic effective shield verdict.
type Decision struct {
	Decision    string   `json:"decision"`
	Reason      string   `json:"reason"`
	Signals     []string `json:"signals"`
	Environment string   `json:"environment"`
	ExceptionID string   `json:"exception_id,omitempty"`
	FailOpen    bool     `json:"fail_open"`
	Source      string   `json:"source"`
}

func matchPattern(patterns []string, pkg Package) bool {
	candidates := []string{pkg.PURL, pkg.Name, pkg.Ecosystem + "/" + pkg.Name, pkg.Name + "@" + pkg.Version, pkg.Ecosystem + "/" + pkg.Name + "@" + pkg.Version}
	for _, pattern := range patterns {
		for _, candidate := range candidates {
			if strings.EqualFold(strings.TrimSpace(pattern), candidate) {
				return true
			}
		}
	}
	return false
}

// Evaluate computes the deterministic shield verdict from policy, environment
// profile, signals and scoped exceptions. Exceptions require active status,
// an approver distinct from the requester, and an unexpired timestamp.
func Evaluate(policy Policy, environment string, pkg Package, signals []Signal, exceptions []Exception, now time.Time) (Decision, error) {
	if err := policy.Normalize(); err != nil {
		return Decision{}, err
	}
	env, err := NormalizeEnvironment(environment)
	if err != nil || env == EnvAll {
		return Decision{}, fmt.Errorf("evaluation environment must be dev, ci or prod")
	}
	allow := append([]string{}, policy.Allow...)
	block := append([]string{}, policy.Block...)
	warn := append([]string{}, policy.Warn...)
	signalPolicy := map[string]string{}
	for id, effect := range policy.SignalPolicy {
		signalPolicy[id] = effect
	}
	failOpen := policy.FailOpen
	if profile, ok := policy.Profiles[env]; ok {
		allow = append(allow, profile.Allow...)
		block = append(block, profile.Block...)
		warn = append(warn, profile.Warn...)
		for id, effect := range profile.SignalPolicy {
			signalPolicy[id] = effect
		}
		if profile.FailOpen != nil {
			failOpen = *profile.FailOpen
		}
	}
	decision := Decision{Environment: env, FailOpen: failOpen, Source: "org-policy", Signals: []string{}}
	if matchPattern(block, pkg) {
		decision.Decision = DecisionBlock
		decision.Reason = "package is explicitly blocked by organization shield policy"
		decision.Source = "policy"
		return decision, nil
	}
	if matchPattern(allow, pkg) {
		decision.Decision = DecisionAllow
		decision.Reason = "package is explicitly allowed by organization shield policy"
		decision.Source = "policy"
		return decision, nil
	}
	// Active scoped exceptions are evaluated only when dual-control approval
	// and expiry constraints hold.
	active := make([]Exception, 0, len(exceptions))
	seenSignals := map[string]bool{}
	for _, signal := range signals {
		if id := strings.TrimSpace(signal.ID); id != "" {
			seenSignals[id] = true
			decision.Signals = append(decision.Signals, id)
		}
	}
	sort.Strings(decision.Signals)
	decision.Signals = uniqueStrings(decision.Signals)
	for _, ex := range exceptions {
		if ex.Status != "active" || strings.TrimSpace(ex.RequestedBy) == "" || strings.TrimSpace(ex.ApprovedBy) == "" ||
			strings.EqualFold(ex.RequestedBy, ex.ApprovedBy) {
			continue
		}
		if !ex.ExpiresAt.After(now) {
			continue
		}
		exEnv, envErr := NormalizeEnvironment(ex.Environment)
		if ex.Environment == "" || ex.Environment == EnvAll {
			exEnv = EnvAll
		} else if envErr != nil {
			continue
		}
		if exEnv != EnvAll && exEnv != env {
			continue
		}
		if ex.Ecosystem != "" && !strings.EqualFold(ex.Ecosystem, pkg.Ecosystem) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(ex.PackageName), pkg.Name) {
			continue
		}
		if ex.Version != "" && ex.Version != pkg.Version {
			continue
		}
		if ex.SignalID != "" {
			if !seenSignals[ex.SignalID] {
				continue
			}
		}
		switch strings.ToLower(strings.TrimSpace(ex.Effect)) {
		case DecisionWarn:
			active = append(active, ex)
		case DecisionAllow, "":
			active = append(active, ex)
		}
	}
	if len(active) > 0 {
		sort.SliceStable(active, func(i, j int) bool { return active[i].ID < active[j].ID })
		chosen := active[0]
		effect := strings.ToLower(strings.TrimSpace(chosen.Effect))
		if effect == "" {
			effect = DecisionAllow
		}
		decision.Decision = effect
		decision.ExceptionID = chosen.ID
		decision.Source = "exception"
		decision.Reason = fmt.Sprintf("active scoped exception %s (%s) approved by a second approver until %s", chosen.ID, effect, chosen.ExpiresAt.UTC().Format(time.RFC3339))
		return decision, nil
	}
	// Signals map through org/profile signal_policy first, then severity.
	blockReason := ""
	warnReason := ""
	for _, signal := range signals {
		id := strings.TrimSpace(signal.ID)
		if id == "" {
			continue
		}
		effect := signalPolicy[id]
		if effect == "" {
			switch strings.ToLower(signal.Severity) {
			case "critical":
				effect = DecisionBlock
			case "high", "medium":
				effect = DecisionWarn
			default:
				effect = DecisionAllow
			}
		}
		switch effect {
		case DecisionBlock:
			if blockReason == "" {
				blockReason = fmt.Sprintf("blocked by signal %s (%s): %s", id, signal.Severity, signal.Explanation)
			}
		case DecisionWarn:
			if warnReason == "" {
				warnReason = fmt.Sprintf("warning from signal %s (%s): %s", id, signal.Severity, signal.Explanation)
			}
		}
	}
	if blockReason != "" {
		decision.Decision = DecisionBlock
		decision.Reason = blockReason
		return decision, nil
	}
	if warnReason != "" || matchPattern(warn, pkg) {
		decision.Decision = DecisionWarn
		if warnReason != "" {
			decision.Reason = warnReason
		} else {
			decision.Reason = "package is on the organization shield warn list"
		}
		return decision, nil
	}
	decision.Decision = DecisionAllow
	decision.Reason = "no blocking or warning policy signal"
	return decision, nil
}

func uniqueStrings(values []string) []string {
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}
