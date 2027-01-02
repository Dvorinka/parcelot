package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	packageurl "github.com/package-url/packageurl-go"
)

// EcosystemCPAN and EcosystemBazel are Parcelot-native ecosystem identifiers
// for Wave 2 formats not exposed as constants in packageurl-go v0.1.7.
const (
	EcosystemCPAN  = "cpan"
	EcosystemBazel = "bazel"
)

var (
	cpanDistRegex = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9_.-]*-[0-9][A-Za-z0-9_.-]*)\s*$`)
	sbtDepRegex   = regexp.MustCompile(`"([A-Za-z0-9_.-]+)"\s*(%%|%)\s*"([A-Za-z0-9_.-]+)"\s*%\s*"([^"$]+)"`)
)

// parseNixFlakeLock parses Nix flake.lock JSON (version 4-7) into pinned nix
// dependency entries using the locked owner/repo and rev (or narHash).
func parseNixFlakeLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var doc struct {
		Version int    `json:"version"`
		Root    string `json:"root"`
		Nodes   map[string]struct {
			Locked struct {
				Type    string `json:"type"`
				Owner   string `json:"owner"`
				Repo    string `json:"repo"`
				Rev     string `json:"rev"`
				Ref     string `json:"ref"`
				URL     string `json:"url"`
				NarHash string `json:"narHash"`
			} `json:"locked"`
			Original struct {
				Type  string `json:"type"`
				Owner string `json:"owner"`
				Repo  string `json:"repo"`
				Ref   string `json:"ref"`
			} `json:"original"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		return result, fmt.Errorf("parse flake.lock: %w", err)
	}
	root := doc.Root
	if root == "" {
		root = "root"
	}
	keys := make([]string, 0, len(doc.Nodes))
	for k := range doc.Nodes {
		if k != root {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	used := map[string]bool{}
	for _, key := range keys {
		node := doc.Nodes[key]
		l := node.Locked
		if l.Type == "path" {
			addWarning(&result.Warnings, "skipped flake.lock input %q because local path inputs are not pinned remote dependencies", key)
			continue
		}
		ns, name := l.Owner, l.Repo
		if name == "" {
			if l.URL != "" {
				if u, err := url.Parse(l.URL); err == nil {
					clean := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), ".git")
					if dir := path.Dir(clean); dir != "." && dir != "/" {
						ns = strings.TrimPrefix(dir, "/")
					}
					name = path.Base(clean)
				}
			}
			if name == "" || name == "." || name == "/" {
				name = key
			}
		}
		ver := l.Rev
		if ver == "" {
			ver = l.NarHash
		}
		if ver == "" {
			addWarning(&result.Warnings, "skipped flake.lock input %q because it has no locked revision or hash", key)
			continue
		}
		locator := uniqueLocator(key+"@"+ver, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       packageurl.TypeNix,
			Namespace:       ns,
			Name:            name,
			Version:         ver,
			ResolvedVersion: ver,
			Integrity:       l.NarHash,
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Locator:         locator,
			Evidence:        stringMap("format", "nix-flake-lock", "input", key, "type", l.Type, "url", l.URL),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("flake.lock contains no locked remote inputs")
	}
	return result, nil
}

// parseCondaLock parses conda-lock.yml (v1/v2) into pinned conda dependencies.
func parseCondaLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var doc struct {
		Version int `yaml:"version"`
		Package []struct {
			Name     string `yaml:"name"`
			Version  string `yaml:"version"`
			Manager  string `yaml:"manager"`
			Platform string `yaml:"platform"`
			Category string `yaml:"category"`
			URL      string `yaml:"url"`
			Hash     struct {
				SHA256 string `yaml:"sha256"`
				MD5    string `yaml:"md5"`
			} `yaml:"hash"`
		} `yaml:"package"`
	}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return result, fmt.Errorf("parse conda-lock.yml: %w", err)
	}
	used := map[string]bool{}
	for _, pkg := range doc.Package {
		name := strings.TrimSpace(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		if name == "" || ver == "" {
			continue
		}
		eco := packageurl.TypeConda
		if strings.EqualFold(pkg.Manager, "pip") {
			eco = packageurl.TypePyPi
		}
		scope := ScopeRuntime
		switch strings.ToLower(strings.TrimSpace(pkg.Category)) {
		case "dev", "development":
			scope = ScopeDevelopment
		case "test":
			scope = ScopeTest
		}
		locator := uniqueLocator(eco+":"+name+"@"+ver+"#"+pkg.Platform, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       eco,
			Name:            name,
			Version:         ver,
			ResolvedVersion: ver,
			Integrity:       pkg.Hash.SHA256,
			Relationship:    RelationshipUnknown,
			Scope:           scope,
			Locator:         locator,
			Evidence:        stringMap("format", "conda-lock", "manager", pkg.Manager, "platform", pkg.Platform, "url", pkg.URL),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("conda-lock.yml contains no pinned packages")
	}
	return result, nil
}

// parseCondaEnvironment parses Conda environment.yml/yaml manifests. Unpinned
// specs record requirement only with an empty Version.
func parseCondaEnvironment(content []byte) (Result, error) {
	result := Result{Supported: true}
	var doc struct {
		Name         string `yaml:"name"`
		Dependencies []any  `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return result, fmt.Errorf("parse environment.yml: %w", err)
	}
	used := map[string]bool{}
	addSpec := func(eco, spec string) {
		spec = strings.TrimSpace(spec)
		if spec == "" || strings.HasPrefix(spec, "#") || strings.ContainsAny(spec, " \t") {
			return
		}
		name, req, ver := splitCondaSpec(spec)
		if name == "" {
			return
		}
		locator := uniqueLocator(eco+":"+name+"@"+req, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       eco,
			Name:            name,
			Version:         ver,
			ResolvedVersion: ver,
			Requirement:     req,
			Relationship:    RelationshipDirect,
			Scope:           ScopeRuntime,
			Locator:         locator,
			Evidence:        stringMap("format", "conda-environment"),
		})
	}
	for _, entry := range doc.Dependencies {
		switch v := entry.(type) {
		case string:
			addSpec(packageurl.TypeConda, v)
		case map[string]any:
			if pipList, ok := v["pip"].([]any); ok {
				for _, item := range pipList {
					if s, ok := item.(string); ok {
						addSpec(packageurl.TypePyPi, s)
					}
				}
			}
		}
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("environment.yml contains no dependencies")
	}
	return result, nil
}

func splitCondaSpec(spec string) (name, req, exact string) {
	if idx := strings.Index(spec, "::"); idx >= 0 {
		spec = spec[idx+2:]
	}
	if i := strings.Index(spec, "=="); i > 0 {
		name = strings.TrimSpace(spec[:i])
		req = strings.TrimSpace(spec[i:])
		v := strings.TrimSpace(spec[i+2:])
		if v != "" && !strings.ContainsAny(v, "*,=<>!~") {
			exact = v
		}
		return name, req, exact
	}
	for _, op := range []string{">=", "<=", "~=", "!=", "=", ">", "<"} {
		if i := strings.Index(spec, op); i > 0 {
			name = strings.TrimSpace(spec[:i])
			req = strings.TrimSpace(spec[i:])
			v := strings.TrimSpace(spec[i+len(op):])
			if op == "=" && v != "" && !strings.ContainsAny(v, "*,=<>!~") {
				exact = v
			}
			return name, req, exact
		}
	}
	return strings.TrimSpace(spec), "", ""
}

// parseCPANFileSnapshot parses Carton cpanfile.snapshot DISTRIBUTIONS entries.
func parseCPANFileSnapshot(content []byte) (Result, error) {
	result := Result{Supported: true}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	inDists := false
	used := map[string]bool{}
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inDists = trimmed == "DISTRIBUTIONS"
			continue
		}
		if !inDists {
			continue
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			m := cpanDistRegex.FindStringSubmatch(line)
			if len(m) != 2 {
				continue
			}
			dist := m[1]
			idx := strings.LastIndex(dist, "-")
			if idx <= 0 || idx+1 >= len(dist) {
				continue
			}
			name, ver := dist[:idx], dist[idx+1:]
			locator := uniqueLocator(name+"@"+ver, used)
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       EcosystemCPAN,
				Name:            name,
				Version:         ver,
				ResolvedVersion: ver,
				Relationship:    RelationshipUnknown,
				Scope:           ScopeRuntime,
				Locator:         locator,
				Evidence:        stringMap("format", "cpanfile-snapshot", "distribution", dist),
			})
		}
	}
	if err := sc.Err(); err != nil {
		return result, fmt.Errorf("read cpanfile.snapshot: %w", err)
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("cpanfile.snapshot contains no DISTRIBUTIONS entries")
	}
	return result, nil
}

// parseBazelModuleLock parses Bazel MODULE.bazel.lock JSON module registry URLs
// and hashes into pinned bazel dependencies.
func parseBazelModuleLock(content []byte) (Result, error) {
	result := Result{Supported: true}
	var doc struct {
		LockFileVersion    int               `json:"lockFileVersion"`
		RegistryFileHashes map[string]string `json:"registryFileHashes"`
		ModuleExtensions   map[string]any    `json:"moduleExtensions"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		return result, fmt.Errorf("parse MODULE.bazel.lock: %w", err)
	}
	urls := make([]string, 0, len(doc.RegistryFileHashes))
	for u := range doc.RegistryFileHashes {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	used := map[string]bool{}
	seen := map[string]bool{}
	for _, rawURL := range urls {
		// BCR layout: .../modules/<name>/<version>/MODULE.bazel
		idx := strings.Index(rawURL, "/modules/")
		if idx < 0 {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(rawURL[idx+len("/modules/"):], "/"), "/")
		if len(parts) < 3 || parts[2] != "MODULE.bazel" {
			continue
		}
		name, ver := parts[0], parts[1]
		if name == "" || ver == "" {
			continue
		}
		key := name + "@" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		locator := uniqueLocator(key, used)
		result.Dependencies = append(result.Dependencies, ParsedDependency{
			Ecosystem:       EcosystemBazel,
			Name:            name,
			Version:         ver,
			ResolvedVersion: ver,
			Integrity:       doc.RegistryFileHashes[rawURL],
			Relationship:    RelationshipUnknown,
			Scope:           ScopeUnknown,
			Locator:         locator,
			Evidence:        stringMap("format", "bazel-module-lock", "registry_url", rawURL),
		})
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("MODULE.bazel.lock contains no pinned registry modules")
	}
	return result, nil
}

// parseSBTBuild extracts literal libraryDependencies coordinates ("group" %% "artifact" % "version")
// from Scala build.sbt and project/plugins.sbt files into Maven-ecosystem entries.
func parseSBTBuild(content []byte) (Result, error) {
	result := Result{Supported: true}
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	used := map[string]bool{}
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		matches := sbtDepRegex.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			group, op, artifact, ver := m[1], m[2], m[3], m[4]
			ver = strings.TrimSpace(ver)
			if ver == "" || strings.ContainsAny(ver, " \t") {
				continue
			}
			scope := ScopeRuntime
			if strings.Contains(line, "% Test") || strings.Contains(line, "% \"test\"") {
				scope = ScopeTest
			} else if strings.Contains(line, "% Provided") {
				scope = ScopeBuild
			}
			locator := uniqueLocator(fmt.Sprintf("%s:%s@%s#L%d", group, artifact, ver, lineNum), used)
			result.Dependencies = append(result.Dependencies, ParsedDependency{
				Ecosystem:       packageurl.TypeMaven,
				Namespace:       group,
				Name:            artifact,
				Version:         ver,
				ResolvedVersion: ver,
				Relationship:    RelationshipDirect,
				Scope:           scope,
				Locator:         locator,
				Evidence:        stringMap("format", "sbt", "operator", op),
			})
		}
	}
	if err := sc.Err(); err != nil {
		return result, fmt.Errorf("read sbt build file: %w", err)
	}
	if len(result.Dependencies) == 0 {
		return result, fmt.Errorf("sbt build file contains no literal libraryDependencies entries")
	}
	return result, nil
}
