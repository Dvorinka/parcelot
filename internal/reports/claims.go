package reports

import (
	"fmt"
	"regexp"
	"strings"
)

// AbsoluteClaim is one matched unsupported security or compliance assertion.
type AbsoluteClaim struct {
	Phrase string
	Offset int
}

var absoluteClaimPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b100\s*%\s*(?:secure|safe|compliant|protected|covered)\b`),
	regexp.MustCompile(`(?i)\b(?:fully|completely|totally)\s+(?:secure|safe|compliant|protected)\b`),
	regexp.MustCompile(`(?i)\b(?:unhackable|impenetrable|invulnerable|zero[- ]risk|no[- ]risk)\b`),
	regexp.MustCompile(`(?i)\bguaranteed\s+(?:secure|safe|compliant|protection|fix)\b`),
	regexp.MustCompile(`(?i)\bnothing\s+to\s+fix\b`),
	regexp.MustCompile(`(?i)\bno\s+(?:vulnerabilities|security\s+issues|risk|risks)\b`),
}

var negationMarkers = []string{
	"not ", "no ", "never ", "without ", "cannot ", "can't ", "doesn't ", "don't ", "isn't ",
	"wasn't ", "aren't ", "unable ", "does not ", "do not ", "is not ", "no evidence of ",
	"does not mean ", "not proof of ", "do not claim ", "does not claim ",
}

// UnsupportedClaims returns absolute security/compliance claims in text. A
// claim preceded by a negation (for example "does not mean no risk") or inside
// quotation marks is not reported. It is intentionally conservative: it guards
// generated narrative, not upstream advisory evidence.
func UnsupportedClaims(text string) []AbsoluteClaim {
	claims := []AbsoluteClaim{}
	for _, pattern := range absoluteClaimPatterns {
		for _, loc := range pattern.FindAllStringIndex(text, -1) {
			start, end := loc[0], loc[1]
			if insideQuotes(text, start) || negatedBefore(text, start) {
				continue
			}
			claims = append(claims, AbsoluteClaim{Phrase: text[start:end], Offset: start})
		}
	}
	return claims
}

func insideQuotes(text string, index int) bool {
	// Count unescaped double quotes before the match; odd means inside quotes.
	count := 0
	for i := 0; i < index && i < len(text); i++ {
		if text[i] == '"' && (i == 0 || text[i-1] != '\\') {
			count++
		}
	}
	return count%2 == 1
}

func negatedBefore(text string, index int) bool {
	start := index - 64
	if start < 0 {
		start = 0
	}
	window := strings.ToLower(text[start:index])
	for _, marker := range negationMarkers {
		if strings.Contains(window, marker) {
			return true
		}
	}
	return false
}

// GuardNarrative returns an error when generated report prose contains an
// absolute claim that recorded evidence cannot support.
func GuardNarrative(text string) error {
	claims := UnsupportedClaims(text)
	if len(claims) == 0 {
		return nil
	}
	phrases := make([]string, 0, len(claims))
	for _, claim := range claims {
		phrases = append(phrases, claim.Phrase)
	}
	return fmt.Errorf("unsupported absolute claim(s) in report narrative: %s", strings.Join(phrases, ", "))
}

// NeutralizeMarkdownHeadingInjection prevents untrusted text from creating new
// Markdown headings or setext heading underlines when included in a report.
func NeutralizeMarkdownHeadingInjection(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "#") {
			lines[i] = strings.Replace(line, "#", `\#`, 1)
			continue
		}
		// Setext heading underline made only of = or - characters.
		if len(trimmed) >= 3 && (strings.Trim(trimmed, "=") == "" || strings.Trim(trimmed, "-") == "") {
			lines[i] = `\` + trimmed
		}
	}
	return strings.Join(lines, "\n")
}

// SafeMarkdownInline renders untrusted single-line text inside a Markdown
// table or paragraph without allowing pipe/HTML/heading structure injection.
func SafeMarkdownInline(text string) string {
	text = strings.ToValidUTF8(text, "")
	text = strings.NewReplacer("\x00", "", "\r", " ", "\n", " ", "\t", " ").Replace(text)
	text = strings.Join(strings.Fields(text), " ")
	replacer := strings.NewReplacer(
		"\\", "\\\\",
		"|", `\|`,
		"`", "\\`",
		"<", "&lt;",
		">", "&gt;",
		"*", "\\*",
		"_", "\\_",
		"[", "\\[",
		"]", "\\]",
	)
	return replacer.Replace(text)
}

// SafeMarkdownURL returns a Markdown-safe URL only for http(s) links without
// parentheses/angle brackets that could break link syntax.
func SafeMarkdownURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "http://") {
		return ""
	}
	if strings.ContainsAny(trimmed, "()<>\"'` \t\r\n") {
		return ""
	}
	return trimmed
}
