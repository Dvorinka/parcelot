// Package sensor implements strictly passive network anomaly detection,
// encrypted offline alert spooling, and read-only Linux OS package inventory.
// It contains zero packet injection or raw socket transmission code.
package sensor

import (
	"fmt"
	"time"
)

// Observation describes one metadata-only passive network observation (ARP, DHCP,
// DNS, or IPv6 RA). Full packet payloads are never required or stored.
type Observation struct {
	Kind       string    `json:"kind"` // arp | dhcp | dns | ipv6_ra
	IP         string    `json:"ip,omitempty"`
	MAC        string    `json:"mac,omitempty"`
	ServerMAC  string    `json:"server_mac,omitempty"`
	Resolver   string    `json:"resolver,omitempty"`
	Domain     string    `json:"domain,omitempty"`
	Answer     string    `json:"answer,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// Config declares trusted network baselines for passive anomaly detection.
type Config struct {
	GatewayIP         string   `json:"gateway_ip"`
	GatewayMAC        string   `json:"gateway_mac"`
	TrustedDHCPMACs   []string `json:"trusted_dhcp_macs"`
	TrustedResolvers  []string `json:"trusted_resolvers"`
	TrustedIPv6Router string   `json:"trusted_ipv6_router"`
}

// Alert is one metadata-only passive anomaly emitted by AnalyzeObservations.
type Alert struct {
	RuleID     string         `json:"rule_id"`
	Severity   string         `json:"severity"`
	Title      string         `json:"title"`
	Detail     string         `json:"detail"`
	Confidence string         `json:"confidence"`
	Metadata   map[string]any `json:"metadata"`
	ObservedAt time.Time      `json:"observed_at"`
}

func contains(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// AnalyzeObservations evaluates passive L2/L3 metadata for ARP spoofing,
// duplicate IPs, rogue DHCP, unexpected DNS resolvers/answers, and rogue IPv6 RAs.
func AnalyzeObservations(obs []Observation, cfg Config) []Alert {
	alerts := []Alert{}
	ipToMAC := map[string]string{}
	dnsAnswers := map[string]string{}

	for _, o := range obs {
		switch o.Kind {
		case "arp":
			if cfg.GatewayIP != "" && o.IP == cfg.GatewayIP && cfg.GatewayMAC != "" && o.MAC != "" && o.MAC != cfg.GatewayMAC {
				alerts = append(alerts, Alert{
					RuleID: "PARCELOT-NET-001", Severity: "CRITICAL",
					Title:      "Gateway MAC changed (possible ARP spoofing)",
					Detail:     fmt.Sprintf("Gateway %s seen with MAC %s (expected %s).", o.IP, o.MAC, cfg.GatewayMAC),
					Confidence: "high",
					Metadata:   map[string]any{"ip": o.IP, "mac": o.MAC, "expected_mac": cfg.GatewayMAC},
					ObservedAt: o.ObservedAt,
				})
			} else if prev, ok := ipToMAC[o.IP]; ok && prev != o.MAC && o.IP != "" && o.MAC != "" {
				alerts = append(alerts, Alert{
					RuleID: "PARCELOT-NET-002", Severity: "HIGH",
					Title:      "Duplicate IP address detected",
					Detail:     fmt.Sprintf("IP %s claimed by both %s and %s.", o.IP, prev, o.MAC),
					Confidence: "medium",
					Metadata:   map[string]any{"ip": o.IP, "mac_a": prev, "mac_b": o.MAC},
					ObservedAt: o.ObservedAt,
				})
			}
			if o.IP != "" && o.MAC != "" {
				ipToMAC[o.IP] = o.MAC
			}
		case "dhcp":
			if len(cfg.TrustedDHCPMACs) > 0 && o.ServerMAC != "" && !contains(cfg.TrustedDHCPMACs, o.ServerMAC) {
				alerts = append(alerts, Alert{
					RuleID: "PARCELOT-NET-003", Severity: "HIGH",
					Title:      "Rogue DHCP server advertisement",
					Detail:     fmt.Sprintf("DHCP response from untrusted MAC %s.", o.ServerMAC),
					Confidence: "high",
					Metadata:   map[string]any{"server_mac": o.ServerMAC},
					ObservedAt: o.ObservedAt,
				})
			}
		case "dns":
			if len(cfg.TrustedResolvers) > 0 && o.Resolver != "" && !contains(cfg.TrustedResolvers, o.Resolver) {
				alerts = append(alerts, Alert{
					RuleID: "PARCELOT-NET-004", Severity: "MEDIUM",
					Title:      "Unexpected DNS resolver observed",
					Detail:     fmt.Sprintf("Query for %s answered by untrusted resolver %s.", o.Domain, o.Resolver),
					Confidence: "medium",
					Metadata:   map[string]any{"domain": o.Domain, "resolver": o.Resolver},
					ObservedAt: o.ObservedAt,
				})
			}
			if o.Domain != "" && o.Answer != "" {
				if prev, ok := dnsAnswers[o.Domain]; ok && prev != o.Answer {
					alerts = append(alerts, Alert{
						RuleID: "PARCELOT-NET-005", Severity: "MEDIUM",
						Title:      "DNS answer mismatch observed",
						Detail:     fmt.Sprintf("%s returned %s then %s.", o.Domain, prev, o.Answer),
						Confidence: "low",
						Metadata:   map[string]any{"domain": o.Domain, "before": prev, "after": o.Answer},
						ObservedAt: o.ObservedAt,
					})
				}
				dnsAnswers[o.Domain] = o.Answer
			}
		case "ipv6_ra":
			if cfg.TrustedIPv6Router != "" && o.ServerMAC != "" && o.ServerMAC != cfg.TrustedIPv6Router {
				alerts = append(alerts, Alert{
					RuleID: "PARCELOT-NET-006", Severity: "HIGH",
					Title:      "Rogue IPv6 router advertisement",
					Detail:     fmt.Sprintf("IPv6 RA from untrusted router MAC %s.", o.ServerMAC),
					Confidence: "high",
					Metadata:   map[string]any{"router_mac": o.ServerMAC, "expected": cfg.TrustedIPv6Router},
					ObservedAt: o.ObservedAt,
				})
			}
		}
	}
	return alerts
}
