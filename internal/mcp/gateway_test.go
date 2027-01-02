package mcp

import (
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/aarts"
)

func TestEvaluateGatewayCall(t *testing.T) {
	pol := GatewayPolicy{
		ServerName:   "third-party-tools",
		AllowedTools: []string{"search", "read"},
		DeniedTools:  []string{"delete_all"},
		MaxRPM:       10,
		RequireAARTS: true,
		Enabled:      true,
	}
	aartsPol := aarts.DefaultPolicy(aarts.ProfileEnterprise)

	if dec := EvaluateGatewayCall(pol, "delete_all", "{}", 0, aartsPol); dec.Allowed {
		t.Fatalf("expected denied tool blocked: %+v", dec)
	}
	if dec := EvaluateGatewayCall(pol, "unknown_tool", "{}", 0, aartsPol); dec.Allowed {
		t.Fatalf("expected non-allowlisted tool blocked: %+v", dec)
	}
	if dec := EvaluateGatewayCall(pol, "search", "ok", 10, aartsPol); dec.Allowed {
		t.Fatalf("expected RPM limit blocked: %+v", dec)
	}
	secret := "sk-1234567890abcdefghijklmnop"
	badAARTS := EvaluateGatewayCall(pol, "search", "token "+secret, 0, aartsPol)
	if badAARTS.Allowed || strings.Contains(badAARTS.RedactedPreview, secret) {
		t.Fatalf("expected AARTS deny with redaction: %+v", badAARTS)
	}
	ok := EvaluateGatewayCall(pol, "search", "query=cve", 1, aartsPol)
	if !ok.Allowed {
		t.Fatalf("expected allowed benign call: %+v", ok)
	}
}
