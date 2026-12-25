package api

import "testing"

func TestSafeRedirectPathRejectsOpenRedirects(t *testing.T) {
	allowed := []string{"/", "/dashboard", "/settings?tab=autonomy", "/vulnerabilities?q=CVE-2026-0001"}
	for _, raw := range allowed {
		if got := safeRedirectPath(raw); got != raw {
			t.Fatalf("safeRedirectPath(%q) = %q, want passthrough", raw, got)
		}
	}
	blocked := []string{
		"", "//evil.example", "///evil.example", "https://evil.example", "http://evil.example",
		"/\\evil.example", "/\r\nSet-Cookie: x=1", "/ok\x00", "javascript:alert(1)", "dashboard",
	}
	for _, raw := range blocked {
		if got := safeRedirectPath(raw); got != "" {
			t.Fatalf("safeRedirectPath(%q) = %q, want empty", raw, got)
		}
	}
}
