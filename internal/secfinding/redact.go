package secfinding

import "regexp"

const RedactedPlaceholder = "[REDACTED]"

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{20,}\b`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`),
}

// RedactSecrets scrubs known secret tokens, private keys, auth headers, and
// URL userinfo credentials from untrusted finding text.
func RedactSecrets(text string) string {
	out := text
	for i, re := range secretPatterns {
		if i == len(secretPatterns)-2 {
			out = re.ReplaceAllString(out, "$1 "+RedactedPlaceholder)
			continue
		}
		if i == len(secretPatterns)-1 {
			out = re.ReplaceAllString(out, "${1}"+RedactedPlaceholder+"@")
			continue
		}
		out = re.ReplaceAllString(out, RedactedPlaceholder)
	}
	return out
}

// RedactMap recursively redacts string values inside JSON-shaped evidence maps.
func RedactMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = redactAny(v)
	}
	return out
}

func redactAny(v any) any {
	switch val := v.(type) {
	case string:
		return RedactSecrets(val)
	case map[string]any:
		return RedactMap(val)
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = redactAny(item)
		}
		return cp
	default:
		return v
	}
}
