// Package shield implements Parcelot's install-time package decision gate:
// package-manager command parsing, local policy/feed evaluation, signed
// offline decision cache, API risk-signal lookup, audit events and wrapper
// execution. Package manager code runs only in the user's CLI process.
package shield

import (
	"path"
	"strings"

	"github.com/dvorinka/parcelot/internal/deps"
)

// Package is one package-manager install target extracted from a command line.
type Package struct {
	Manager   string `json:"manager"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	Spec      string `json:"spec"`
}

// Invocation is a parsed package-manager command. Install is false for
// non-install commands (which the wrapper delegates without package checks).
type Invocation struct {
	Manager   string
	Ecosystem string
	Install   bool
	Packages  []Package
}

var managerEcosystems = map[string]string{
	"npm": "npm", "pnpm": "npm", "yarn": "npm", "bun": "npm",
	"pip": "pypi", "pip3": "pypi", "uv": "pypi", "poetry": "pypi",
	"cargo":    "cargo",
	"go":       "golang",
	"gem":      "gem",
	"composer": "composer",
	"dotnet":   "nuget",
	"nuget":    "nuget",
	"pub":      "pub",
	"dart":     "pub",
}

// ManagerNames lists the package-manager executable names shield wraps.
func ManagerNames() []string {
	return []string{"npm", "pnpm", "yarn", "bun", "pip", "pip3", "uv", "poetry", "cargo", "go", "gem", "composer", "dotnet", "pub", "dart"}
}

func normalizeManager(raw string) string {
	name := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")))
	name = strings.TrimSuffix(name, ".exe")
	if name == "pip3.12" || strings.HasPrefix(name, "pip3.") {
		return "pip3"
	}
	return name
}

func ecosystemForManager(manager string) string {
	return managerEcosystems[manager]
}

var flagsWithValue = map[string]map[string]bool{
	"npm":      {"--registry": true, "--prefix": true, "--cache": true, "--tag": true, "--otp": true, "--save-prefix": true},
	"pnpm":     {"--registry": true, "--dir": true, "--filter": true, "--workspace-root": false},
	"yarn":     {"--registry": true, "--cwd": true},
	"bun":      {"--cwd": true},
	"pip":      {"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-i": true, "--index-url": true, "--extra-index-url": true, "-f": true, "--find-links": true, "-t": true, "--target": true},
	"pip3":     {"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-i": true, "--index-url": true, "--extra-index-url": true, "-f": true, "--find-links": true, "-t": true, "--target": true},
	"uv":       {"--index-url": true, "--extra-index-url": true, "--directory": true, "--project": true, "--python": true},
	"poetry":   {"--directory": true, "--source": true, "--python": true},
	"cargo":    {"--version": true, "-v": true, "--path": true, "--git": true, "--branch": true, "--tag": true, "--rev": true, "--registry": true, "--index": true, "-p": true, "--package": true},
	"go":       {"-mod": true, "--mod": true},
	"gem":      {"-v": true, "--version": true, "--source": true, "--platform": true},
	"composer": {"--working-dir": true, "-d": true, "--repository": true},
	"dotnet":   {"-v": true, "--version": true, "--source": true, "-s": true, "-f": true, "--framework": true, "--project": true},
	"pub":      {"--directory": true, "-C": true},
}

func flagsTakingValue(manager, token string) bool {
	if set, ok := flagsWithValue[manager]; ok && set[token] {
		return true
	}
	return false
}

// ParseInvocation extracts install targets for supported managers. Unknown
// managers return an empty Invocation; flag values and local paths are
// skipped rather than guessed as packages.
func ParseInvocation(rawManager string, args []string) Invocation {
	manager := normalizeManager(rawManager)
	ecosystem := ecosystemForManager(manager)
	inv := Invocation{Manager: manager, Ecosystem: ecosystem}
	if ecosystem == "" {
		return inv
	}
	var verb string
	var rest []string
	switch manager {
	case "npm", "pnpm", "yarn", "bun":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "install" && verb != "i" && verb != "add" && verb != "update" && verb != "upgrade" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, func(spec string) (string, string, bool) {
			return parseNPMOrCargoSpec(spec)
		})
	case "pip", "pip3":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "install" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, parsePipSpec)
	case "uv":
		// uv pip install ... OR uv add ...
		if len(args) >= 2 && normalizeManager(args[0]) == "pip" && args[1] == "install" {
			verb, rest = "install", args[2:]
		} else {
			verb, rest = firstVerbAndRest(args, manager)
		}
		if verb != "install" && verb != "add" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, parsePipSpec)
	case "poetry":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "add" && verb != "install" {
			return inv
		}
		if verb == "install" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, parsePipSpec)
	case "cargo":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "install" && verb != "add" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectCargoPackages(manager, ecosystem, rest)
	case "go":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "get" && verb != "install" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, parseGoSpec)
	case "gem":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "install" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectGemPackages(manager, ecosystem, rest)
	case "composer":
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "require" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, parseComposerSpec)
	case "dotnet", "nuget":
		inv.Install, inv.Packages = parseDotnet(args, manager, ecosystem)
	case "pub", "dart":
		if len(args) >= 2 && args[0] == "pub" {
			args = args[1:]
		}
		verb, rest = firstVerbAndRest(args, manager)
		if verb != "add" {
			return inv
		}
		inv.Install = true
		inv.Packages = collectPackages(manager, ecosystem, rest, parsePubSpec)
	}
	return inv
}

func firstVerbAndRest(args []string, manager string) (string, []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			if flagsTakingValue(manager, arg) {
				i++
			}
			continue
		}
		return strings.ToLower(arg), args[i+1:]
	}
	return "", nil
}

func collectPackages(manager, ecosystem string, args []string, parser func(string) (string, string, bool)) []Package {
	out := []Package{}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if flagsTakingValue(manager, arg) {
				i++
			}
			continue
		}
		name, version, ok := parser(arg)
		if !ok {
			continue
		}
		if pkg, ok := newPackage(manager, ecosystem, name, version, arg); ok {
			out = append(out, pkg)
		}
	}
	return out
}

func newPackage(manager, ecosystem, name, version, spec string) (Package, bool) {
	name = strings.TrimSpace(name)
	version = strings.TrimPrefix(strings.TrimSpace(version), "=")
	version = strings.TrimPrefix(version, "v")
	// Keep semver prerelease/build exact; strip requirement operators that
	// would misrepresent an unpinned install as a specific version.
	if strings.HasPrefix(version, "^") || strings.HasPrefix(version, "~") || strings.ContainsAny(version, "<>* ") {
		version = ""
	}
	if name == "" || strings.ContainsAny(name, " \t\r\n\x00") || len(name) > 214 {
		return Package{}, false
	}
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "/") || strings.Contains(name, "://") || strings.HasPrefix(name, "file:") {
		return Package{}, false
	}
	purl := ""
	if constructed, err := deps.MakePURL(ecosystem, "", name, version); err == nil {
		purl = constructed
	} else if constructed, err := deps.MakePURL(ecosystem, "", name, "0.0.0"); err == nil {
		// Unpinned packages still get a stable identity for cache/policy keys.
		purl = strings.TrimSuffix(constructed, "@0.0.0")
	}
	if purl == "" {
		return Package{}, false
	}
	return Package{Manager: manager, Ecosystem: ecosystem, Name: name, Version: version, PURL: purl, Spec: spec}, true
}

func parseNPMOrCargoSpec(spec string) (string, string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.HasPrefix(spec, "-") || strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+") {
		return "", "", false
	}
	if strings.HasPrefix(spec, "@") {
		// Scoped npm package: @scope/name[@version]
		if idx := strings.Index(spec[1:], "@"); idx >= 0 {
			cut := idx + 1
			name, version := spec[:cut], spec[cut+1:]
			if name == "" || strings.Count(name, "/") != 1 {
				return "", "", false
			}
			return name, version, true
		}
		if strings.Count(spec, "/") != 1 {
			return "", "", false
		}
		return spec, "", true
	}
	if idx := strings.LastIndex(spec, "@"); idx > 0 {
		return spec[:idx], spec[idx+1:], true
	}
	return spec, "", true
}

func parsePipSpec(spec string) (string, string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.ContainsAny(spec, " \t\r\n") || strings.Contains(spec, "/") || strings.HasSuffix(strings.ToLower(spec), ".whl") {
		return "", "", false
	}
	for _, op := range []string{"===", "=="} {
		if idx := strings.Index(spec, op); idx > 0 {
			return spec[:idx], spec[idx+len(op):], true
		}
	}
	// Requirement specifiers (>=, <, ~=) keep the package name but leave the
	// installed version unpinned.
	if idx := strings.IndexAny(spec, "<>~!="); idx > 0 {
		return spec[:idx], "", true
	}
	return spec, "", true
}

func parseGoSpec(spec string) (string, string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.HasPrefix(spec, "-") {
		return "", "", false
	}
	if idx := strings.LastIndex(spec, "@"); idx > 0 {
		return spec[:idx], spec[idx+1:], true
	}
	return spec, "", true
}

func parseComposerSpec(spec string) (string, string, bool) {
	spec = strings.TrimSpace(spec)
	if !strings.Contains(spec, "/") {
		return "", "", false
	}
	if idx := strings.LastIndex(spec, ":"); idx > len(spec)-2 {
		return "", "", false
	} else if idx > 0 {
		return spec[:idx], spec[idx+1:], true
	}
	return spec, "", true
}

func parsePubSpec(spec string) (string, string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", false
	}
	if idx := strings.Index(spec, ":"); idx > 0 {
		return spec[:idx], spec[idx+1:], true
	}
	return spec, "", true
}

func collectCargoPackages(manager, ecosystem string, args []string) []Package {
	out := []Package{}
	version := ""
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--version" || arg == "-v" {
			if i+1 < len(args) {
				version = strings.TrimSpace(args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--version=") {
			version = strings.TrimPrefix(arg, "--version=")
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if flagsTakingValue(manager, arg) {
				i++
			}
			continue
		}
		if strings.ContainsAny(arg, "/\\") || strings.HasPrefix(arg, ".") {
			continue
		}
		name, ver, ok := parseNPMOrCargoSpec(arg)
		if !ok {
			continue
		}
		if ver == "" {
			ver = version
		}
		if pkg, ok := newPackage(manager, ecosystem, name, ver, arg); ok {
			out = append(out, pkg)
		}
	}
	return out
}

func collectGemPackages(manager, ecosystem string, args []string) []Package {
	out := []Package{}
	version := ""
	names := []string{}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "-v" || arg == "--version" {
			if i+1 < len(args) {
				version = strings.TrimSpace(args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--version=") {
			version = strings.TrimPrefix(arg, "--version=")
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if flagsTakingValue(manager, arg) {
				i++
			}
			continue
		}
		names = append(names, arg)
	}
	for i, name := range names {
		ver := version
		if ver == "" && i == len(names)-1 && strings.HasSuffix(name, ".gem") {
			continue
		}
		if pkg, ok := newPackage(manager, ecosystem, name, ver, name); ok {
			out = append(out, pkg)
		}
	}
	return out
}

func parseDotnet(args []string, manager, ecosystem string) (bool, []Package) {
	// dotnet add <project> package <name> [--version <v>]
	if len(args) == 0 || strings.ToLower(args[0]) != "add" {
		return false, nil
	}
	name := ""
	version := ""
	seenPackage := false
	for i := 1; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if arg == "--version" || arg == "-v" {
			if i+1 < len(args) {
				version = strings.TrimSpace(args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--version=") {
			version = strings.TrimPrefix(arg, "--version=")
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if flagsTakingValue(manager, arg) {
				i++
			}
			continue
		}
		if strings.EqualFold(arg, "package") {
			seenPackage = true
			continue
		}
		if seenPackage && name == "" {
			name = arg
		}
	}
	if !seenPackage || name == "" {
		return true, nil
	}
	if pkg, ok := newPackage(manager, ecosystem, name, version, name); ok {
		return true, []Package{pkg}
	}
	return true, nil
}
