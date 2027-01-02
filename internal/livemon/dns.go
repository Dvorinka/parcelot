package livemon

import (
	"fmt"
	"sort"
	"strings"
)

// DNSChange records one added, removed, or modified DNS record value.
type DNSChange struct {
	Type   string `json:"type"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Kind   string `json:"kind"` // added | removed | changed
}

var takeoverSuffixes = []string{
	".github.io",
	".herokuapp.com",
	".azurewebsites.net",
	".cloudfront.net",
	".s3.amazonaws.com",
	".netlify.app",
	".vercel.app",
}

// DiffDNS computes deterministic record drift between previous and current snapshots.
func DiffDNS(prev, curr map[string]string) []DNSChange {
	keys := map[string]bool{}
	for k := range prev {
		keys[k] = true
	}
	for k := range curr {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	changes := []DNSChange{}
	for _, k := range sorted {
		b, okB := prev[k]
		a, okA := curr[k]
		switch {
		case !okB && okA:
			changes = append(changes, DNSChange{Type: k, After: a, Kind: "added"})
		case okB && !okA:
			changes = append(changes, DNSChange{Type: k, Before: b, Kind: "removed"})
		case b != a:
			changes = append(changes, DNSChange{Type: k, Before: b, After: a, Kind: "changed"})
		}
	}
	return changes
}

// EvaluateDNS checks DNSSEC, CAA, dangling CNAME/takeover candidates, and record drift.
func EvaluateDNS(domain string, records map[string]string, prev map[string]string) ([]Finding, []DNSChange) {
	out := []Finding{}
	changes := DiffDNS(prev, records)
	if len(changes) > 0 && len(prev) > 0 {
		out = append(out, Finding{
			Category: "dns_security", RuleID: "PARCELOT-DNS-001", Severity: "MEDIUM",
			Title:       fmt.Sprintf("DNS record drift detected (%d changes)", len(changes)),
			Detail:      fmt.Sprintf("Records changed for %s compared to prior baseline observation.", domain),
			Remediation: "Verify drift matches an authorized change window and update baseline if expected.",
		})
	}
	if cname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(records["CNAME"]), ".")); cname != "" {
		resolved := strings.TrimSpace(records["CNAME_TARGET_RESOLVED"])
		for _, sfx := range takeoverSuffixes {
			if strings.HasSuffix(cname, sfx) && (resolved == "false" || resolved == "nxdomain") {
				out = append(out, Finding{
					Category: "dns_security", RuleID: "PARCELOT-DNS-002", Severity: "HIGH",
					Title:       "Potential dangling CNAME / subdomain takeover",
					Detail:      fmt.Sprintf("%s points to unresolved third-party target %s.", domain, cname),
					Remediation: "Remove the stale CNAME record or reclaim the target service resource immediately.",
				})
				break
			}
		}
	}
	if strings.TrimSpace(records["CAA"]) == "" {
		out = append(out, Finding{
			Category: "dns_security", RuleID: "PARCELOT-DNS-003", Severity: "LOW",
			Title:       "Missing CAA record",
			Detail:      fmt.Sprintf("%s does not restrict which CAs may issue certificates.", domain),
			Remediation: "Add a CAA record naming authorized certificate authorities.",
		})
	}
	if strings.EqualFold(strings.TrimSpace(records["DNSSEC"]), "unsigned") {
		out = append(out, Finding{
			Category: "dns_security", RuleID: "PARCELOT-DNS-004", Severity: "LOW",
			Title:       "DNSSEC unsigned",
			Detail:      fmt.Sprintf("%s lacks DS/DNSKEY chain validation.", domain),
			Remediation: "Enable DNSSEC signing at your registrar and DNS host.",
		})
	}
	return out, changes
}
