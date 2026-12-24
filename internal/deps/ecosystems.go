package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

var (
	gemSpecLineRegex = regexp.MustCompile(`^ {4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)$`)
	gemDepLineRegex  = regexp.MustCompile(`^ {2}([A-Za-z0-9_.-]+)(?:\s+\(([^)]+)\))?!?$`)
	pomPropRegex     = regexp.MustCompile(`\$\{([^}]+)\}`)
)

func parseGemfileLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)

	section := ""
	inSpecs := false
	directReqs := map[string]string{}
	type gemSpec struct {
		name    string
		version string
	}
	var specs []gemSpec

	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			inSpecs = false
			continue
		}
		isTopLevel := !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t")
		if isTopLevel {
			section = trimmed
			inSpecs = false
			continue
		}
		switch section {
		case "GEM":
			if trimmed == "specs:" {
				inSpecs = true
				continue
			}
			if inSpecs {
				if m := gemSpecLineRegex.FindStringSubmatch(line); len(m) == 3 {
					name := strings.TrimSpace(m[1])
					ver := stripGemPlatform(strings.TrimSpace(m[2]))
					if name != "" && ver != "" {
						specs = append(specs, gemSpec{name: name, version: ver})
					}
				}
			}
		case "DEPENDENCIES":
			if m := gemDepLineRegex.FindStringSubmatch(line); len(m) >= 2 {
				name := strings.TrimSpace(m[1])
				req := ""
				if len(m) == 3 {
					req = strings.TrimSpace(m[2])
				}
				directReqs[name] = req
			}
		}
	}
	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read Gemfile.lock: %w", err)
	}
	if len(specs) == 0 && len(directReqs) == 0 {
		return Result{Supported: true}, fmt.Errorf("gemfile lockfile contains no GEM specs")
	}

	dedup := map[string]ParsedDependency{}
	locators := map[string]bool{}
	for _, sp := range specs {
		canon := sp.name + "@" + sp.version
		if _, exists := dedup[canon]; exists {
			continue
		}
		// Platforms may lock different versions of one gem; locators must stay unique.
		locator := sp.name
		if locators[locator] {
			locator = canon
		}
		locators[locator] = true
		rel := RelationshipTransitive
		req, isDirect := directReqs[sp.name]
		if isDirect {
			rel = RelationshipDirect
		}
		dedup[canon] = ParsedDependency{
			Ecosystem:       packageurl.TypeGem,
			Name:            sp.name,
			Version:         sp.version,
			ResolvedVersion: sp.version,
			Relationship:    rel,
			Scope:           ScopeRuntime,
			Requirement:     req,
			Locator:         locator,
			Evidence:        stringMap("format", "gemfile-lock"),
		}
	}
	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}

// stripGemPlatform follows Bundler's lockfile grammar: everything after the
// first hyphen is the platform ("1.16.2-x86_64-linux", "1.8.1-x64-mingw32").
func stripGemPlatform(raw string) string {
	version, _, _ := strings.Cut(raw, "-")
	return version
}

type composerLockFile struct {
	Packages    []composerPackage `json:"packages"`
	PackagesDev []composerPackage `json:"packages-dev"`
}

type composerPackage struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	License []string `json:"license"`
	Dist    struct {
		Shasum string `json:"shasum"`
		Type   string `json:"type"`
	} `json:"dist"`
}

func parseComposerLock(content []byte) (Result, error) {
	var lock composerLockFile
	if err := json.Unmarshal(content, &lock); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse composer.lock: %w", err)
	}
	if len(lock.Packages) == 0 && len(lock.PackagesDev) == 0 {
		return Result{Supported: true}, fmt.Errorf("composer.lock contains no packages")
	}
	result := Result{Supported: true}
	dedup := map[string]ParsedDependency{}

	appendGroup := func(pkgs []composerPackage, scope string) {
		for _, pkg := range pkgs {
			fullName := strings.TrimSpace(pkg.Name)
			ns, name, ok := strings.Cut(fullName, "/")
			if !ok || ns == "" || name == "" {
				addWarning(&result.Warnings, "skipped composer package %q without vendor/name identity", fullName)
				continue
			}
			ver := strings.TrimSpace(pkg.Version)
			if ver == "" || strings.HasPrefix(strings.ToLower(ver), "dev-") {
				addWarning(&result.Warnings, "skipped non-pinned composer package %s@%q", fullName, ver)
				continue
			}
			canon := fullName + "@" + ver
			if _, exists := dedup[canon]; exists {
				continue
			}
			ev := stringMap("format", "composer-lock")
			for _, lic := range pkg.License {
				if norm := NormalizeSPDXLicense(lic); norm != "" {
					ev["license"] = norm
					break
				}
			}
			dedup[canon] = ParsedDependency{
				Ecosystem:       packageurl.TypeComposer,
				Namespace:       strings.ToLower(ns),
				Name:            strings.ToLower(name),
				Version:         ver,
				ResolvedVersion: ver,
				Relationship:    RelationshipUnknown,
				Scope:           scope,
				Integrity:       strings.TrimSpace(pkg.Dist.Shasum),
				Locator:         fullName,
				Evidence:        ev,
			}
		}
	}

	appendGroup(lock.Packages, ScopeRuntime)
	appendGroup(lock.PackagesDev, ScopeDevelopment)

	result.Dependencies = sortYarnDeps(dedup)
	return result, nil
}

var (
	gemfileGemRegex      = regexp.MustCompile(`^\s*gem\s+["']([^"']+)["']\s*(?:,\s*["']([^"']+)["'])?`)
	gemfileGroupRegex    = regexp.MustCompile(`^\s*group\s+(.+?)\s+do\b`)
	gemExactVersionRegex = regexp.MustCompile(`^[0-9]+\.[0-9]+(?:\.[0-9]+)*(?:[-.]?[A-Za-z0-9]+)?$`)
)

// parseGemfile is the manifest fallback used when Gemfile.lock is absent.
// Requirements stay constraints unless a bare exact version is declared;
// FilterAuthoritativeBySourcePath drops this file when a lockfile exists.
func parseGemfile(content []byte) (Result, error) {
	result := Result{Supported: true}
	scope := ScopeRuntime
	groupDepth := 0
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := gemfileGroupRegex.FindStringSubmatch(line); len(m) == 2 {
			groupDepth++
			g := strings.ToLower(m[1])
			switch {
			case strings.Contains(g, "test"):
				scope = ScopeTest
			case strings.Contains(g, "development") || strings.Contains(g, "dev"):
				scope = ScopeDevelopment
			default:
				scope = ScopeRuntime
			}
			continue
		}
		if trimmed == "end" && groupDepth > 0 {
			groupDepth--
			if groupDepth == 0 {
				scope = ScopeRuntime
			}
			continue
		}
		m := gemfileGemRegex.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		name := strings.TrimSpace(m[1])
		req := strings.TrimSpace(m[2])
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		version := ""
		if req != "" && gemExactVersionRegex.MatchString(req) {
			version = req
		}
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeGem,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipDirect,
			Scope:           scope,
			Requirement:     req,
			Locator:         name,
			Depth:           intPointer(0),
			Evidence:        stringMap("format", "gemfile"),
		})
	}
	if err := sc.Err(); err != nil {
		return Result{Supported: true}, fmt.Errorf("read Gemfile: %w", err)
	}
	return result, nil
}

type composerManifest struct {
	Require    map[string]string `json:"require"`
	RequireDev map[string]string `json:"require-dev"`
	License    json.RawMessage   `json:"license"`
}

var composerExactVersionRegex = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.\-]+)?$`)

// parseComposerJSON is the manifest fallback used when composer.lock is
// absent. Platform packages (php, ext-*, lib-*) are skipped; lockfiles win
// through FilterAuthoritativeBySourcePath precedence.
func parseComposerJSON(content []byte) (Result, error) {
	var manifest composerManifest
	if err := json.Unmarshal(content, &manifest); err != nil {
		return Result{Supported: true}, fmt.Errorf("parse composer.json: %w", err)
	}
	result := Result{Supported: true}
	appendSection := func(section map[string]string, scope string) {
		names := make([]string, 0, len(section))
		for n := range section {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, fullName := range names {
			constraint := strings.TrimSpace(section[fullName])
			lower := strings.ToLower(fullName)
			if lower == "php" || strings.HasPrefix(lower, "ext-") || strings.HasPrefix(lower, "lib-") || strings.HasPrefix(lower, "hhvm") {
				continue
			}
			ns, name, ok := strings.Cut(fullName, "/")
			if !ok || ns == "" || name == "" {
				addWarning(&result.Warnings, "skipped composer.json requirement %q without vendor/name identity", fullName)
				continue
			}
			version := ""
			if composerExactVersionRegex.MatchString(constraint) {
				version = constraint
			}
			ev := stringMap("format", "composer-json")
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypeComposer,
				Namespace:       strings.ToLower(ns),
				Name:            strings.ToLower(name),
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipDirect,
				Scope:           scope,
				Requirement:     constraint,
				Locator:         fullName,
				Depth:           intPointer(0),
				Evidence:        ev,
			})
		}
	}
	appendSection(manifest.Require, ScopeRuntime)
	appendSection(manifest.RequireDev, ScopeDevelopment)
	return result, nil
}

func resolvePOMText(raw string, props map[string]string) string {
	resolved := raw
	for attempt := 0; attempt < 4; attempt++ {
		next := pomPropRegex.ReplaceAllStringFunc(resolved, func(expr string) string {
			key := strings.TrimSuffix(strings.TrimPrefix(expr, "${"), "}")
			if val, ok := props[key]; ok {
				return val
			}
			return expr
		})
		if next == resolved {
			break
		}
		resolved = next
	}
	return resolved
}
