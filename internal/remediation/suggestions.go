package remediation

import (
	"fmt"
	"strings"
)

// FixSuggestion is the deterministic remediation guidance Parcelot adds to
// automatically opened pull requests and tracking issues.
type FixSuggestion struct {
	PackageName    string
	Ecosystem      string
	SourcePath     string
	CurrentVersion string
	TargetVersion  string
	LockfilePath   string
	Commands       [][]string
	Summary        string
}

// CommandLines renders Commands as shell-ready lines, one per command.
func (s FixSuggestion) CommandLines() []string {
	lines := make([]string, 0, len(s.Commands))
	for _, argv := range s.Commands {
		if len(argv) == 0 {
			continue
		}
		lines = append(lines, strings.Join(argv, " "))
	}
	return lines
}

// SuggestFix returns upgrade and lockfile-regeneration guidance for one
// package. It only derives commands from static ecosystem and manifest data;
// it never executes anything.
func SuggestFix(ecosystem, sourcePath, packageName, currentVersion, targetVersion string) FixSuggestion {
	pkg := strings.TrimSpace(packageName)
	eco := strings.TrimSpace(ecosystem)
	src := strings.TrimSpace(sourcePath)
	target := strings.TrimSpace(targetVersion)
	if target == "" {
		target = strings.TrimPrefix(target, "v")
	}
	s := FixSuggestion{
		PackageName:    pkg,
		Ecosystem:      eco,
		SourcePath:     src,
		CurrentVersion: strings.TrimSpace(currentVersion),
		TargetVersion:  target,
	}
	if pkg == "" {
		s.Summary = "No automatic upgrade is available; track the advisory upstream."
		return s
	}
	if target == "" {
		s.Summary = fmt.Sprintf("No fixed version is published yet for `%s`; track the advisory upstream or apply a mitigation until a patched release lands.", pkg)
		return s
	}
	commands, lockfile, ok := RegenCommands(eco, src, pkg, target)
	if ok {
		s.Commands = commands
		s.LockfilePath = lockfile
		location := "the manifest"
		if src != "" {
			location = "`" + src + "`"
		}
		if lockfile != "" {
			s.Summary = fmt.Sprintf("Upgrade `%s` to `%s` in %s, then regenerate `%s`:", pkg, target, location, lockfile)
		} else {
			s.Summary = fmt.Sprintf("Upgrade `%s` to `%s` in %s:", pkg, target, location)
		}
		return s
	}
	location := "the manifest"
	if src != "" {
		location = "`" + src + "`"
	}
	s.Summary = fmt.Sprintf("Upgrade `%s` to `%s` in %s and regenerate the lockfile with your package manager.", pkg, target, location)
	return s
}
