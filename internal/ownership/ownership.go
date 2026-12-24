// Package ownership parses repository CODEOWNERS files and resolves path
// owners for findings and notification routing.
package ownership

import (
	"regexp"
	"strings"
	"sync"
)

// Rule is one parsed CODEOWNERS line: a repository path pattern and its owners.
type Rule struct {
	Pattern string   `json:"pattern"`
	Owners  []string `json:"owners"`
}

// Parse extracts ordered CODEOWNERS rules. Later matching rules win, matching
// GitHub's last-match-wins behavior. Comments, blank lines and lines without
// owners are ignored.
func Parse(content string) []Rule {
	rules := []Rule{}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments (unescaped # tokens).
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pattern := fields[0]
		owners := make([]string, 0, len(fields)-1)
		for _, owner := range fields[1:] {
			if owner == "" || strings.HasPrefix(owner, "#") {
				break
			}
			owners = append(owners, owner)
		}
		if len(owners) == 0 {
			continue
		}
		rules = append(rules, Rule{Pattern: pattern, Owners: owners})
	}
	return rules
}

// OwnersForPath returns the owners of the last CODEOWNERS rule matching path,
// or the fallback owner when no rule matches.
func OwnersForPath(rules []Rule, path, fallback string) []string {
	normalized := strings.TrimPrefix(strings.TrimSpace(strings.ReplaceAll(path, "\\", "/")), "./")
	normalized = strings.TrimPrefix(normalized, "/")
	for i := len(rules) - 1; i >= 0; i-- {
		rule := rules[i]
		if len(rule.Owners) == 0 || strings.TrimSpace(rule.Pattern) == "" {
			continue
		}
		if matchPattern(rule.Pattern, normalized) {
			return append([]string(nil), rule.Owners...)
		}
	}
	if strings.TrimSpace(fallback) == "" {
		return []string{"unowned"}
	}
	return []string{fallback}
}

// OwnerForPath returns a display string for the path's owner: matched
// CODEOWNERS entries joined by comma, otherwise fallback.
func OwnerForPath(rules []Rule, path, fallback string) string {
	return strings.Join(OwnersForPath(rules, path, fallback), ", ")
}

// FallbackOwner derives the repository namespace owner from a full repo name.
func FallbackOwner(repoFullName string) string {
	name := strings.Trim(strings.TrimSpace(repoFullName), "/")
	if idx := strings.LastIndex(name, "/"); idx > 0 {
		return name[:idx]
	}
	if name == "" {
		return "unowned"
	}
	return name
}

// Normalize canonicalizes an owner for comparison: trims whitespace, a leading
// @ and case.
func Normalize(owner string) string {
	return strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(owner), "@")))
}

// MatchesOwner reports whether a rule owner filter matches any of owners.
// An empty rule owner matches everything.
func MatchesOwner(ruleOwner string, owners []string) bool {
	want := Normalize(ruleOwner)
	if want == "" {
		return true
	}
	for _, owner := range owners {
		if Normalize(owner) == want {
			return true
		}
	}
	return false
}

var (
	patternCache sync.Map // pattern -> *regexp.Regexp
)

func matchPattern(pattern, path string) bool {
	re, ok := patternCache.Load(pattern)
	if !ok {
		compiled, err := compilePattern(pattern)
		if err != nil {
			return false
		}
		re, _ = patternCache.LoadOrStore(pattern, compiled)
	}
	return re.(*regexp.Regexp).MatchString(path)
}

func compilePattern(pattern string) (*regexp.Regexp, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return regexp.Compile("^$")
	}
	// Negated CODEOWNERS patterns are not valid owners rules; skip.
	if strings.HasPrefix(p, "!") {
		return regexp.Compile("^$")
	}
	p = strings.ReplaceAll(p, "\\", "/")
	anchored := strings.HasPrefix(p, "/")
	p = strings.TrimPrefix(p, "/")
	directory := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")
	hasSlash := strings.Contains(p, "/")

	var b strings.Builder
	if anchored || hasSlash {
		b.WriteString("^")
	} else {
		b.WriteString(`(?:^|.*/)`)
	}
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				i++
				if i+1 < len(p) && p[i+1] == '/' {
					i++
					b.WriteString(`(?:.*/)?`)
				} else {
					b.WriteString(`.*`)
				}
			} else {
				b.WriteString(`[^/]*`)
			}
		case '?':
			b.WriteString(`[^/]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(p[i])))
		}
	}
	if directory {
		b.WriteString(`(?:/.*)?$`)
	} else {
		b.WriteString(`$`)
	}
	return regexp.Compile(b.String())
}
