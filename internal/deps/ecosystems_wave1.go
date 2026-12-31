package deps

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"
)

var (
	mixLockLineRegex      = regexp.MustCompile(`^\s*"([^"]+)"\s*(?:=>|:)\s*\{:(hex|git|path|github|hg|svn),\s*(.*)$`)
	mixHexFieldsRegex     = regexp.MustCompile(`^:([A-Za-z0-9_@]+),\s*"([^"]+)"`)
	cabalConstraintRegex  = regexp.MustCompile(`^(?:any\.)?([A-Za-z0-9][A-Za-z0-9-]*)\s*==\s*([^\s,]+)`)
	cartfileResolvedRegex = regexp.MustCompile(`^\s*(github|git|binary)\s+"([^"]+)"\s+"([^"]+)"`)
)

func parseSwiftPackageResolved(content []byte) (Result, error) {
	result := Result{Supported: true}
	var document struct {
		Version int `json:"version"`
		Pins    []struct {
			Identity string `json:"identity"`
			Kind     string `json:"kind"`
			Location string `json:"location"`
			State    struct {
				Version  string `json:"version"`
				Revision string `json:"revision"`
				Branch   string `json:"branch"`
			} `json:"state"`
		} `json:"pins"`
		Object struct {
			Pins []struct {
				Package       string `json:"package"`
				RepositoryURL string `json:"repositoryURL"`
				State         struct {
					Version  string `json:"version"`
					Revision string `json:"revision"`
					Branch   string `json:"branch"`
				} `json:"state"`
			} `json:"pins"`
		} `json:"object"`
	}
	if err := json.Unmarshal(content, &document); err != nil {
		return result, fmt.Errorf("parse Package.resolved: %w", err)
	}
	type pin struct {
		name, identity, kind, location, version, revision, branch string
	}
	var pins []pin
	for _, p := range document.Pins {
		pins = append(pins, pin{p.Identity, p.Identity, p.Kind, p.Location, p.State.Version, p.State.Revision, p.State.Branch})
	}
	for _, p := range document.Object.Pins {
		pins = append(pins, pin{p.Package, p.Package, "", p.RepositoryURL, p.State.Version, p.State.Revision, p.State.Branch})
	}
	used := map[string]bool{}
	for _, p := range pins {
		if p.kind != "" && !strings.EqualFold(p.kind, "remoteSourceControl") {
			addWarning(&result.Warnings, "skipped Package.resolved pin %q because kind %q is not a remote source control package", p.name, p.kind)
			continue
		}
		if strings.TrimSpace(p.version) == "" {
			if strings.TrimSpace(p.branch) != "" {
				addWarning(&result.Warnings, "skipped Package.resolved pin %q because it tracks branch %q without a pinned version", p.name, p.branch)
			} else {
				addWarning(&result.Warnings, "skipped Package.resolved pin %q because it has no pinned version", p.name)
			}
			continue
		}
		namespace, repoName := swiftRepositoryParts(p.location)
		name := repoName
		if name == "" {
			name = p.name
		}
		if name == "" {
			addWarning(&result.Warnings, "skipped Package.resolved pin %q because it has no package identity", p.identity)
			continue
		}
		locator := uniqueLocator(name+"@"+p.version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeSwift,
			Namespace:       namespace,
			Name:            name,
			Version:         p.version,
			ResolvedVersion: p.version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Locator:         locator,
			Evidence:        stringMap("format", "swift-package-resolved", "identity", p.identity, "revision", p.revision, "location", p.location),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("package.resolved contains no pinned remote packages with versions")
	}
	return result, nil
}

func swiftRepositoryParts(location string) (namespace, name string) {
	raw := strings.TrimSpace(location)
	raw = strings.TrimSuffix(raw, "/")
	raw = strings.TrimSuffix(raw, ".git")
	if raw == "" {
		return "", ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		cleaned := strings.TrimPrefix(strings.TrimPrefix(raw, "/"), "./")
		parts := strings.Split(cleaned, "/")
		if len(parts) >= 2 {
			return strings.Join(parts[:len(parts)-1], "/"), parts[len(parts)-1]
		}
		return "", path.Base(cleaned)
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) == 0 || segments[0] == "" {
		return parsed.Host, ""
	}
	ns := parsed.Host
	if len(segments) > 1 {
		ns = parsed.Host + "/" + strings.Join(segments[:len(segments)-1], "/")
	}
	return ns, segments[len(segments)-1]
}

func parseMixLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	used := map[string]bool{}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		matches := mixLockLineRegex.FindStringSubmatch(line)
		if len(matches) == 0 {
			continue
		}
		key, source, rest := matches[1], matches[2], matches[3]
		if !strings.EqualFold(source, "hex") {
			addWarning(&result.Warnings, "skipped mix.lock entry %q because source %q is not Hex", key, source)
			continue
		}
		hexFields := mixHexFieldsRegex.FindStringSubmatch(strings.TrimSpace(rest))
		if len(hexFields) == 0 {
			addWarning(&result.Warnings, "skipped mix.lock entry %q because version is not pinned", key)
			continue
		}
		name, version := hexFields[1], hexFields[2]
		if strings.TrimSpace(version) == "" {
			addWarning(&result.Warnings, "skipped mix.lock entry %q because version is empty", key)
			continue
		}
		locator := uniqueLocator(name+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeHex,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeRuntime,
			Locator:         locator,
			Evidence:        stringMap("format", "mix-lock", "key", key),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("mix.lock contains no pinned Hex packages")
	}
	return result, nil
}

func parseConanLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var document struct {
		Requires       []string `json:"requires"`
		BuildRequires  []string `json:"build_requires"`
		PythonRequires []string `json:"python_requires"`
		GraphLock      struct {
			Nodes map[string]struct {
				Ref string `json:"ref"`
			} `json:"nodes"`
		} `json:"graph_lock"`
	}
	if err := json.Unmarshal(content, &document); err != nil {
		return result, fmt.Errorf("parse conan.lock: %w", err)
	}
	used := map[string]bool{}
	addRef := func(rawRef, scope string) {
		ref := strings.TrimSpace(rawRef)
		if ref == "" {
			return
		}
		if idx := strings.IndexAny(ref, "#%"); idx >= 0 {
			ref = ref[:idx]
		}
		name, version, ok := strings.Cut(ref, "/")
		name, version = strings.TrimSpace(name), strings.TrimSpace(version)
		version, _, _ = strings.Cut(version, "@")
		if !ok || name == "" || version == "" {
			addWarning(&result.Warnings, "skipped conan.lock reference %q because it has no name/version", rawRef)
			return
		}
		locator := uniqueLocator(name+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeConan,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           scope,
			Locator:         locator,
			Evidence:        stringMap("format", "conan-lock"),
		})
	}
	for _, ref := range document.Requires {
		addRef(ref, ScopeRuntime)
	}
	for _, ref := range document.BuildRequires {
		addRef(ref, ScopeBuild)
	}
	for _, ref := range document.PythonRequires {
		addRef(ref, ScopeBuild)
	}
	nodeIDs := make([]string, 0, len(document.GraphLock.Nodes))
	for id := range document.GraphLock.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)
	for _, id := range nodeIDs {
		node := document.GraphLock.Nodes[id]
		if strings.TrimSpace(node.Ref) != "" {
			addRef(node.Ref, ScopeUnknown)
		}
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("conan.lock contains no pinned package references")
	}
	return result, nil
}

func parseJuliaManifest(content []byte) (Result, error) {
	result := Result{Supported: true}
	var document map[string]any
	if err := toml.Unmarshal(content, &document); err != nil {
		return result, fmt.Errorf("parse Julia Manifest.toml: %w", err)
	}
	used := map[string]bool{}
	appendEntry := func(name string, entry map[string]any) {
		version, _ := entry["version"].(string)
		version = strings.TrimSpace(version)
		if name == "" || version == "" {
			return
		}
		uuidValue, _ := entry["uuid"].(string)
		locator := uniqueLocator(name+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeJulia,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Locator:         locator,
			Evidence:        stringMap("format", "julia-manifest", "uuid", uuidValue),
		})
	}
	appendSection := func(name string, value any) bool {
		switch typed := value.(type) {
		case []any:
			for _, item := range typed {
				if entry, ok := item.(map[string]any); ok {
					appendEntry(name, entry)
				}
			}
			return len(typed) > 0
		case map[string]any:
			appendEntry(name, typed)
			return true
		}
		return false
	}
	if deps, ok := document["deps"].(map[string]any); ok {
		keys := make([]string, 0, len(deps))
		for key := range deps {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			appendSection(key, deps[key])
		}
	}
	// Legacy Manifest.toml formats store package tables at top level.
	reserved := map[string]bool{"deps": true, "manifest_format": true, "project_hash": true, "julia_version": true, "language": true, "format": true}
	for key, value := range document {
		if reserved[key] {
			continue
		}
		appendSection(key, value)
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("julia Manifest.toml contains no package entries with versions")
	}
	return result, nil
}

func parseRenvLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var document struct {
		Packages map[string]struct {
			Package    string `json:"Package"`
			Version    string `json:"Version"`
			Source     string `json:"Source"`
			Repository string `json:"Repository"`
		} `json:"Packages"`
	}
	if err := json.Unmarshal(content, &document); err != nil {
		return result, fmt.Errorf("parse renv.lock: %w", err)
	}
	keys := make([]string, 0, len(document.Packages))
	for key := range document.Packages {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	used := map[string]bool{}
	for _, key := range keys {
		entry := document.Packages[key]
		name := strings.TrimSpace(entry.Package)
		if name == "" {
			name = key
		}
		source := strings.TrimSpace(entry.Source)
		if source != "" && !strings.EqualFold(source, "Repository") &&
			!strings.EqualFold(source, "CRAN") && !strings.EqualFold(source, "Bioconductor") {
			addWarning(&result.Warnings, "skipped renv.lock package %q because source %q is not a supported repository", name, source)
			continue
		}
		version := strings.TrimSpace(entry.Version)
		if name == "" || version == "" {
			addWarning(&result.Warnings, "skipped renv.lock package %q because version is empty", key)
			continue
		}
		locator := uniqueLocator(name+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeCran,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Locator:         locator,
			Evidence:        stringMap("format", "renv-lock", "source", source, "repository", entry.Repository),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("renv.lock contains no repository-backed pinned packages")
	}
	return result, nil
}

func parseCabalFreeze(content []byte) (Result, error) {
	result := Result{Supported: true}
	used := map[string]bool{}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if idx := strings.Index(line, "--"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		line = strings.TrimPrefix(line, "constraints:")
		line = strings.TrimPrefix(line, "constraints")
		for _, part := range strings.Split(line, ",") {
			matches := cabalConstraintRegex.FindStringSubmatch(strings.TrimSpace(part))
			if len(matches) != 3 {
				continue
			}
			name, version := matches[1], strings.TrimSpace(matches[2])
			name, version = strings.TrimSpace(name), strings.TrimSpace(version)
			if name == "" || version == "" {
				continue
			}
			locator := uniqueLocator(name+"@"+version, used)
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypeHackage,
				Name:            name,
				Version:         version,
				ResolvedVersion: version,
				Relationship:    RelationshipUnknown,
				Scope:           ScopeRuntime,
				Locator:         locator,
				Evidence:        stringMap("format", "cabal-freeze"),
			})
		}
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("cabal freeze file contains no pinned constraints")
	}
	return result, nil
}

func parseStackLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var document struct {
		Packages []struct {
			Completed struct {
				Name    string `yaml:"name"`
				Version string `yaml:"version"`
				Hackage string `yaml:"hackage"`
			} `yaml:"completed"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(content, &document); err != nil {
		return result, fmt.Errorf("parse stack.yaml.lock: %w", err)
	}
	used := map[string]bool{}
	for _, pkg := range document.Packages {
		name, version := strings.TrimSpace(pkg.Completed.Name), strings.TrimSpace(pkg.Completed.Version)
		if name == "" || version == "" {
			hackage := strings.TrimSpace(pkg.Completed.Hackage)
			if idx := strings.Index(hackage, "@"); idx >= 0 {
				hackage = hackage[:idx]
			}
			if idx := strings.LastIndex(hackage, "-"); idx > 0 {
				name, version = hackage[:idx], hackage[idx+1:]
			}
		}
		if name == "" || version == "" {
			addWarning(&result.Warnings, "skipped stack.yaml.lock package because name or version is missing")
			continue
		}
		locator := uniqueLocator(name+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeHackage,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeBuild,
			Locator:         locator,
			Evidence:        stringMap("format", "stack-lock"),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("stack.yaml.lock contains no pinned packages")
	}
	return result, nil
}

func parseHelmChartLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var document struct {
		Dependencies []struct {
			Name       string `yaml:"name"`
			Version    string `yaml:"version"`
			Repository string `yaml:"repository"`
		} `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(content, &document); err != nil {
		return result, fmt.Errorf("parse Chart.lock: %w", err)
	}
	used := map[string]bool{}
	for _, dep := range document.Dependencies {
		name, version := strings.TrimSpace(dep.Name), strings.TrimSpace(dep.Version)
		if name == "" || version == "" {
			addWarning(&result.Warnings, "skipped Chart.lock dependency with missing name or version")
			continue
		}
		locator := uniqueLocator(name+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeHelm,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipDirect,
			Scope:           ScopeRuntime,
			Locator:         locator,
			Evidence:        stringMap("format", "helm-chart-lock", "repository", dep.Repository),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("chart.lock contains no pinned dependencies")
	}
	return result, nil
}

var (
	podLockEntryRegex     = regexp.MustCompile(`^ {2}- ([^()]+?) \(([^)]+)\):?\s*$`)
	podLockDirectRegex    = regexp.MustCompile(`^ {2}- ([^()\s]+)(?: \(([^)]+)\))?`)
	podLockSectionHeading = regexp.MustCompile(`^[A-Z][A-Z ]*:$`)
)

func parsePodfileLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	section := ""
	type pod struct {
		name, version string
	}
	var pods []pod
	direct := map[string]bool{}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if podLockSectionHeading.MatchString(trimmed) && !strings.HasPrefix(line, " ") {
			section = trimmed
			continue
		}
		switch section {
		case "PODS:":
			if matches := podLockEntryRegex.FindStringSubmatch(line); len(matches) == 3 {
				pods = append(pods, pod{strings.TrimSpace(matches[1]), strings.TrimSpace(matches[2])})
			}
		case "DEPENDENCIES:":
			if matches := podLockDirectRegex.FindStringSubmatch(line); len(matches) >= 2 {
				direct[strings.TrimSpace(matches[1])] = true
			}
		}
	}
	used := map[string]bool{}
	for _, p := range pods {
		if p.name == "" || p.version == "" {
			continue
		}
		relationship := RelationshipTransitive
		if direct[p.name] {
			relationship = RelationshipDirect
		}
		locator := uniqueLocator(p.name+"@"+p.version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeCocoapods,
			Name:            p.name,
			Version:         p.version,
			ResolvedVersion: p.version,
			Relationship:    relationship,
			Scope:           ScopeRuntime,
			Locator:         locator,
			Evidence:        stringMap("format", "podfile-lock"),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("podfile.lock contains no pinned pods entries")
	}
	return result, nil
}

func parseCartfileResolved(content []byte) (Result, error) {
	result := Result{Supported: true}
	used := map[string]bool{}
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		matches := cartfileResolvedRegex.FindStringSubmatch(line)
		if len(matches) != 4 {
			continue
		}
		kind, location, version := matches[1], strings.TrimSpace(matches[2]), strings.TrimSpace(matches[3])
		if version == "" {
			addWarning(&result.Warnings, "skipped Cartfile.resolved entry %q because version is empty", location)
			continue
		}
		var namespace, name string
		if strings.EqualFold(kind, "github") {
			owner, repo, ok := strings.Cut(strings.Trim(location, "/"), "/")
			if !ok || owner == "" || repo == "" {
				addWarning(&result.Warnings, "skipped Cartfile.resolved github entry %q because it is not owner/repo", location)
				continue
			}
			namespace, name = owner, repo
		} else {
			namespace, name = swiftRepositoryParts(location)
			if name == "" {
				name = path.Base(strings.TrimSuffix(location, "/"))
			}
		}
		if name == "" {
			addWarning(&result.Warnings, "skipped Cartfile.resolved entry %q because name is empty", location)
			continue
		}
		locator := uniqueLocator(location+"@"+version, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeCarthage,
			Namespace:       namespace,
			Name:            name,
			Version:         version,
			ResolvedVersion: version,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeRuntime,
			Locator:         locator,
			Evidence:        stringMap("format", "cartfile-resolved", "kind", kind, "location", location),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("cartfile.resolved contains no pinned entries")
	}
	return result, nil
}

func uniqueLocator(base string, used map[string]bool) string {
	locator := base
	suffix := 2
	for used[locator] {
		locator = fmt.Sprintf("%s#%d", base, suffix)
		suffix++
	}
	used[locator] = true
	return locator
}
