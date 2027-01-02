package livemon

import (
	"strings"
	"testing"
	"time"
)

func TestEmailPostureAndDMARCReport(t *testing.T) {
	manyLookups := "v=spf1 " + strings.Repeat("include:a.example ", 11) + "+all"
	findings := EvaluateEmail(EmailRecords{
		Domain:    "example.com",
		SPF:       manyLookups,
		DMARC:     "v=DMARC1; p=none",
		DKIM:      "v=DKIM1; k=rsa; p=SHORT",
		MXRecords: []string{"mail.example.com"},
	})
	want := map[string]bool{
		"PARCELOT-MAIL-002": false,
		"PARCELOT-MAIL-003": false,
		"PARCELOT-MAIL-005": false,
		"PARCELOT-MAIL-006": false,
		"PARCELOT-MAIL-007": false,
		"PARCELOT-MAIL-008": false,
	}
	for _, f := range findings {
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Fatalf("missing expected finding %s in %+v", id, findings)
		}
	}

	dmarcXML := `<feedback>
		<report_metadata><org_name>MailHost</org_name><report_id>rep-1</report_id></report_metadata>
		<policy_published><domain>example.com</domain></policy_published>
		<record><row><count>10</count><policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record>
		<record><row><count>2</count><policy_evaluated><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row></record>
	</feedback>`
	sum, err := ParseDMARCReport(strings.NewReader(dmarcXML))
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalMsgs != 12 || sum.DKIMPass != 10 || sum.FailedPolicy != 2 {
		t.Fatalf("unexpected DMARC summary: %+v", sum)
	}
}

func TestDNSDriftAndDanglingCNAME(t *testing.T) {
	prev := map[string]string{"A": "198.51.100.1", "CNAME": "old.github.io"}
	curr := map[string]string{"A": "198.51.100.2", "CNAME": "old.github.io", "CNAME_TARGET_RESOLVED": "nxdomain", "DNSSEC": "unsigned"}
	findings, changes := EvaluateDNS("app.example.com", curr, prev)
	if len(changes) < 2 {
		t.Fatalf("expected drift changes, got %+v", changes)
	}
	hasTakeover := false
	for _, f := range findings {
		if f.RuleID == "PARCELOT-DNS-002" {
			hasTakeover = true
		}
	}
	if !hasTakeover {
		t.Fatalf("expected dangling CNAME finding, got %+v", findings)
	}
}

func TestNormalizeLogsDedupeAndCorrelate(t *testing.T) {
	lines := []string{
		"CEF:0|Vendor|FW|1.0|100|Port scan blocked|8|src=192.0.2.10",
		"CEF:0|Vendor|FW|1.0|100|Port scan blocked|8|src=192.0.2.10",
		"LEEF:2.0|Vendor|IDS|1.0|Malicious beacon|src=192.0.2.11",
		`{"src_ip":"192.0.2.5","dest_ip":"10.0.0.2","alert":{"signature":"ET MALWARE C2 Beacon"}}`,
		`{"id.orig_h":"192.0.2.9","id.resp_h":"10.0.0.3","note":"SSL::Invalid_Server_Cert"}`,
		"<131>Jan 2 10:00:00 fw01 kernel: deny tcp 192.0.2.1",
	}
	evs := NormalizeLogs(lines)
	if len(evs) != 5 {
		t.Fatalf("expected 5 deduped log events, got %d: %+v", len(evs), evs)
	}

	alert := CorrelateExposedNow(CorrelationInput{
		AssetID: "a1", AssetValue: "api.example.com", ProjectID: "p1",
		KEVVulnIDs: []string{"CVE-2026-1234"}, DriftCount: 1, SensorAlerts: 1, Owner: "platform",
	})
	if alert == nil || alert.Severity != "CRITICAL" {
		t.Fatalf("expected CRITICAL correlated alert, got %+v", alert)
	}
	if empty := CorrelateExposedNow(CorrelationInput{AssetID: "a2"}); empty != nil {
		t.Fatalf("expected nil alert when no signals exist, got %+v", empty)
	}
	_ = time.Now()
}
