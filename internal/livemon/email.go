// Package livemon provides passive-first email/DNS/live-app security posture
// checks, bounded IDS/WAF/syslog normalization, and exposure correlation.
package livemon

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// Finding is one normalized posture finding returned by email, DNS, app, or log checks.
type Finding struct {
	Category    string `json:"category"` // email_security | dns_security | live_app | network_threat
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// EmailRecords supplies DNS TXT/MX inputs for deterministic offline/online email posture evaluation.
type EmailRecords struct {
	Domain    string
	SPF       string
	DMARC     string
	DKIM      string
	MTASTS    string
	TLSRPT    string
	MXRecords []string
}

// EvaluateEmail checks SPF lookup limits and qualifier, DKIM key strength,
// DMARC policy/alignment, MTA-STS, TLS-RPT, and MX presence. Never modifies DNS.
func EvaluateEmail(rec EmailRecords) []Finding {
	out := []Finding{}
	spf := strings.TrimSpace(rec.SPF)
	if spf == "" {
		out = append(out, Finding{
			Category: "email_security", RuleID: "PARCELOT-MAIL-001", Severity: "HIGH",
			Title:       "Missing SPF record",
			Detail:      fmt.Sprintf("Domain %s has no SPF TXT record.", rec.Domain),
			Remediation: "Publish TXT record: v=spf1 -all (or include your authorized mail senders before -all).",
		})
	} else {
		lookups := countSPFLookups(spf)
		if lookups > 10 {
			out = append(out, Finding{
				Category: "email_security", RuleID: "PARCELOT-MAIL-002", Severity: "MEDIUM",
				Title:       "SPF exceeds 10 DNS lookup limit",
				Detail:      fmt.Sprintf("SPF record requires %d DNS-querying mechanisms (RFC 7208 max 10).", lookups),
				Remediation: "Flatten or remove redundant include:/a:/mx:/redirect= mechanisms so total lookups <= 10.",
			})
		}
		if strings.Contains(spf, "+all") {
			out = append(out, Finding{
				Category: "email_security", RuleID: "PARCELOT-MAIL-003", Severity: "CRITICAL",
				Title:       "Permissive SPF +all qualifier",
				Detail:      "SPF record permits any IP address to spoof mail for this domain.",
				Remediation: "Replace +all with ~all during testing and -all once authorized senders are verified.",
			})
		}
	}

	dmarc := strings.TrimSpace(rec.DMARC)
	if dmarc == "" {
		out = append(out, Finding{
			Category: "email_security", RuleID: "PARCELOT-MAIL-004", Severity: "HIGH",
			Title:       "Missing DMARC record",
			Detail:      fmt.Sprintf("_dmarc.%s has no DMARC TXT record.", rec.Domain),
			Remediation: fmt.Sprintf("Publish _dmarc.%s TXT: v=DMARC1; p=quarantine; rua=mailto:dmarc@%s", rec.Domain, rec.Domain),
		})
	} else if strings.Contains(strings.ToLower(dmarc), "p=none") {
		out = append(out, Finding{
			Category: "email_security", RuleID: "PARCELOT-MAIL-005", Severity: "MEDIUM",
			Title:       "DMARC policy in monitor-only mode (p=none)",
			Detail:      "Unauthenticated mail is not quarantined or rejected.",
			Remediation: "Review aggregate reports, then advance to p=quarantine and p=reject.",
		})
	}

	dkim := strings.TrimSpace(rec.DKIM)
	if dkim != "" && strings.Contains(strings.ToLower(dkim), "k=rsa") && len(dkim) < 280 {
		out = append(out, Finding{
			Category: "email_security", RuleID: "PARCELOT-MAIL-006", Severity: "MEDIUM",
			Title:       "Possible weak DKIM RSA key (<2048-bit)",
			Detail:      "DKIM public key length suggests a short RSA key.",
			Remediation: "Rotate selector to a 2048-bit RSA or Ed25519 DKIM key.",
		})
	}
	if strings.TrimSpace(rec.MTASTS) == "" && len(rec.MXRecords) > 0 {
		out = append(out, Finding{
			Category: "email_security", RuleID: "PARCELOT-MAIL-007", Severity: "LOW",
			Title:       "Missing MTA-STS policy record",
			Detail:      fmt.Sprintf("_mta-sts.%s not published for inbound mail encryption enforcement.", rec.Domain),
			Remediation: "Publish _mta-sts TXT and /.well-known/mta-sts.txt with mode: testing then enforce.",
		})
	}
	if strings.TrimSpace(rec.TLSRPT) == "" && len(rec.MXRecords) > 0 {
		out = append(out, Finding{
			Category: "email_security", RuleID: "PARCELOT-MAIL-008", Severity: "LOW",
			Title:       "Missing TLS-RPT record",
			Detail:      fmt.Sprintf("_smtp._tls.%s not published.", rec.Domain),
			Remediation: fmt.Sprintf("Publish _smtp._tls.%s TXT: v=TLSRPTv1; rua=mailto:tlsrpt@%s", rec.Domain, rec.Domain),
		})
	}
	return out
}

func countSPFLookups(spf string) int {
	n := 0
	for _, tok := range strings.Fields(strings.ToLower(spf)) {
		tok = strings.TrimLeft(tok, "+-~?")
		switch {
		case strings.HasPrefix(tok, "include:"),
			strings.HasPrefix(tok, "redirect="),
			strings.HasPrefix(tok, "exists:"),
			tok == "a" || strings.HasPrefix(tok, "a:") || strings.HasPrefix(tok, "a/"),
			tok == "mx" || strings.HasPrefix(tok, "mx:") || strings.HasPrefix(tok, "mx/"),
			tok == "ptr" || strings.HasPrefix(tok, "ptr:"):
			n++
		}
	}
	return n
}

// DMARCAggregateSummary holds bounded counts extracted from a DMARC aggregate XML report.
type DMARCAggregateSummary struct {
	OrgName      string `json:"org_name"`
	ReportID     string `json:"report_id"`
	Domain       string `json:"domain"`
	TotalMsgs    int    `json:"total_messages"`
	DKIMPass     int    `json:"dkim_pass"`
	SPFPass      int    `json:"spf_pass"`
	FailedPolicy int    `json:"failed_policy"`
}

// ParseDMARCReport safely parses bounded DMARC aggregate XML without external entities.
func ParseDMARCReport(r io.Reader) (DMARCAggregateSummary, error) {
	data, err := io.ReadAll(io.LimitReader(r, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return DMARCAggregateSummary{}, fmt.Errorf("DMARC report exceeds 2 MiB or could not be read")
	}
	var feedback struct {
		Metadata struct {
			OrgName  string `xml:"org_name"`
			ReportID string `xml:"report_id"`
		} `xml:"report_metadata"`
		Policy struct {
			Domain string `xml:"domain"`
		} `xml:"policy_published"`
		Records []struct {
			Row struct {
				Count           int `xml:"count"`
				PolicyEvaluated struct {
					DKIM string `xml:"dkim"`
					SPF  string `xml:"spf"`
				} `xml:"policy_evaluated"`
			} `xml:"row"`
		} `xml:"record"`
	}
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	dec.Entity = map[string]string{} // disable custom XML entities
	if err := dec.Decode(&feedback); err != nil {
		return DMARCAggregateSummary{}, fmt.Errorf("invalid DMARC XML: %w", err)
	}
	sum := DMARCAggregateSummary{
		OrgName:  strings.TrimSpace(feedback.Metadata.OrgName),
		ReportID: strings.TrimSpace(feedback.Metadata.ReportID),
		Domain:   strings.TrimSpace(feedback.Policy.Domain),
	}
	for _, rec := range feedback.Records {
		c := rec.Row.Count
		if c < 0 {
			continue
		}
		sum.TotalMsgs += c
		dkimOK := strings.EqualFold(rec.Row.PolicyEvaluated.DKIM, "pass")
		spfOK := strings.EqualFold(rec.Row.PolicyEvaluated.SPF, "pass")
		if dkimOK {
			sum.DKIMPass += c
		}
		if spfOK {
			sum.SPFPass += c
		}
		if !dkimOK && !spfOK {
			sum.FailedPolicy += c
		}
	}
	return sum, nil
}
