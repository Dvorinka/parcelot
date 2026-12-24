package ownership

import (
	"reflect"
	"testing"
)

func TestParseAndMatchCODEOWNERS(t *testing.T) {
	rules := Parse(`
# comment
* @fallback-team
*.js @js-team @alice
/apps/web/ @web-team
services/api/** @api-team
docs/ @docs-team reviewer@example.com

`)
	if len(rules) != 5 {
		t.Fatalf("rules = %#v, want 5", rules)
	}
	cases := []struct {
		path string
		want []string
	}{
		{"apps/web/src/app.tsx", []string{"@web-team"}},
		{"apps/web/package.json", []string{"@web-team"}},
		{"services/api/internal/x.go", []string{"@api-team"}},
		{"packages/ui/button.js", []string{"@js-team", "@alice"}},
		{"README.md", []string{"@fallback-team"}},
		{"docs/runbook.md", []string{"@docs-team", "reviewer@example.com"}},
		{"unknown/other.go", []string{"@fallback-team"}},
	}
	for _, tc := range cases {
		got := OwnersForPath(rules, tc.path, "acme")
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("OwnersForPath(%q) = %#v, want %#v", tc.path, got, tc.want)
		}
	}
	// Last matching rule wins: *.js after * overrides readme? Use a path under
	// apps/web with a trailing js pattern in reverse order.
	ordered := Parse("*.js @js-team\napps/web/*.js @web-js\n")
	if got := OwnersForPath(ordered, "apps/web/app.js", "acme"); !reflect.DeepEqual(got, []string{"@web-js"}) {
		t.Fatalf("last matching rule = %#v", got)
	}
	if got := OwnerForPath(rules, "README.md", "acme"); got != "@fallback-team" {
		t.Fatalf("OwnerForPath = %q", got)
	}
	if got := OwnerForPath(rules, "unmatched/path.go", "acme"); got != "@fallback-team" {
		// * matches everything, so fallback only applies without a catch-all.
		t.Fatalf("catch-all owner = %q", got)
	}
	noRule := Parse("Gemfile.lock @ruby-team\n")
	if got := OwnerForPath(noRule, "go.mod", FallbackOwner("acme/app")); got != "acme" {
		t.Fatalf("fallback owner = %q, want acme", got)
	}
}

func TestFallbackOwnerAndMatchesOwner(t *testing.T) {
	if got := FallbackOwner("acme/app"); got != "acme" {
		t.Fatalf("FallbackOwner = %q", got)
	}
	if got := FallbackOwner("group/sub/app"); got != "group/sub" {
		t.Fatalf("FallbackOwner nested = %q", got)
	}
	if !MatchesOwner("@Web-Team", []string{"@web-team", "@alice"}) {
		t.Fatal("expected owner match to ignore case and @")
	}
	if !MatchesOwner("", []string{"anything"}) {
		t.Fatal("empty owner filter should match all")
	}
	if MatchesOwner("@api-team", []string{"@web-team"}) {
		t.Fatal("expected owner mismatch")
	}
}
