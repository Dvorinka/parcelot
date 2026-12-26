package api

import (
	"net/url"
	"strings"
)

// safeRedirectPath accepts only same-site absolute paths (for example /dashboard).
// Protocol-relative targets, backslashes, control characters and absolute URLs
// are rejected to prevent open redirects.
func safeRedirectPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return ""
	}
	if strings.ContainsAny(trimmed, "\\\r\n\x00") {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return ""
	}
	return trimmed
}
