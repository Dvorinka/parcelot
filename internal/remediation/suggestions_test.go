package remediation

import (
	"strings"
	"testing"
)

func TestSuggestFixCommands(t *testing.T) {
	s := SuggestFix("npm", "apps/web/package.json", "lodash", "4.17.20", "4.17.21")
	if s.TargetVersion != "4.17.21" || s.LockfilePath != "apps/web/package-lock.json" {
		t.Fatalf("unexpected suggestion: %+v", s)
	}
	lines := s.CommandLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "npm install --package-lock-only --ignore-scripts") {
		t.Fatalf("unexpected npm commands: %v", lines)
	}
	if !strings.Contains(s.Summary, "regenerate") {
		t.Fatalf("expected lockfile hint in %q", s.Summary)
	}

	goSug := SuggestFix("golang", "go.mod", "github.com/jackc/pgx/v5", "v5.7.6", "5.9.0")
	lines = goSug.CommandLines()
	if len(lines) != 2 || !strings.Contains(lines[0], "go get github.com/jackc/pgx/v5@v5.9.0") || lines[1] != "go mod tidy" {
		t.Fatalf("unexpected go commands: %v", lines)
	}

	noFix := SuggestFix("npm", "package.json", "left-pad", "1.3.0", "")
	if len(noFix.Commands) != 0 || !strings.Contains(noFix.Summary, "No fixed version") {
		t.Fatalf("unexpected no-fix suggestion: %+v", noFix)
	}

	maven := SuggestFix("maven", "pom.xml", "com.google.guava:guava", "33.0.0-jre", "33.3.1-jre")
	if len(maven.Commands) != 0 || !strings.Contains(maven.Summary, "Upgrade") || !strings.Contains(maven.Summary, "33.3.1-jre") {
		t.Fatalf("unexpected maven suggestion: %+v", maven)
	}
}
