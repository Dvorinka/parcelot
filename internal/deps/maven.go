package deps

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

type mavenDependencyXML struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Optional   string `xml:"optional"`
	Type       string `xml:"type"`
	Classifier string `xml:"classifier"`
}

type mavenPropertiesXML map[string]string

func (p *mavenPropertiesXML) UnmarshalXML(dec *xml.Decoder, start xml.StartElement) error {
	*p = mavenPropertiesXML{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch el := tok.(type) {
		case xml.StartElement:
			var val string
			if err := dec.DecodeElement(&val, &el); err != nil {
				return err
			}
			(*p)[el.Name.Local] = strings.TrimSpace(val)
		case xml.EndElement:
			if el.Name == start.Name {
				return nil
			}
		}
	}
}

type mavenPOMXML struct {
	XMLName              xml.Name             `xml:"project"`
	GroupID              string               `xml:"groupId"`
	ArtifactID           string               `xml:"artifactId"`
	Version              string               `xml:"version"`
	Packaging            string               `xml:"packaging"`
	ParentGroupID        string               `xml:"parent>groupId"`
	ParentArtifactID     string               `xml:"parent>artifactId"`
	ParentVersion        string               `xml:"parent>version"`
	RelativePath         string               `xml:"parent>relativePath"`
	Properties           mavenPropertiesXML   `xml:"properties"`
	DependencyManagement []mavenDependencyXML `xml:"dependencyManagement>dependencies>dependency"`
	Dependencies         []mavenDependencyXML `xml:"dependencies>dependency"`
	Modules              []string             `xml:"modules>module"`
	Licenses             []struct {
		Name string `xml:"name"`
	} `xml:"licenses>license"`
}

type mavenResolvedDep struct {
	GroupID    string
	ArtifactID string
	Version    string
	Scope      string
	Optional   bool
}

type mavenModel struct {
	path      string
	raw       mavenPOMXML
	parent    *mavenModel
	group     string
	artifact  string
	version   string
	props     map[string]string
	managed   map[string]mavenResolvedDep
	licenses  []string
	resolved  bool
	resolving bool
}

func mavenCoordinateKey(group, artifact, version string) string {
	return strings.TrimSpace(group) + ":" + strings.TrimSpace(artifact) + ":" + strings.TrimSpace(version)
}

func mavenNaiveKey(raw mavenPOMXML) string {
	group := strings.TrimSpace(raw.GroupID)
	if group == "" {
		group = strings.TrimSpace(raw.ParentGroupID)
	}
	version := strings.TrimSpace(raw.Version)
	if version == "" {
		version = strings.TrimSpace(raw.ParentVersion)
	}
	return mavenCoordinateKey(group, raw.ArtifactID, version)
}

func parseMavenPOM(content []byte) (mavenPOMXML, error) {
	var raw mavenPOMXML
	dec := xml.NewDecoder(bytes.NewReader(content))
	if err := dec.Decode(&raw); err != nil {
		return mavenPOMXML{}, fmt.Errorf("parse pom.xml: %w", err)
	}
	if raw.XMLName.Local != "project" {
		return mavenPOMXML{}, fmt.Errorf("pom.xml missing <project> root element")
	}
	return raw, nil
}

// ResolvePOMFiles parses a set of Maven POM files together so child modules
// inherit parent properties, dependencyManagement versions and licenses.
// Files without a parent in the set still resolve their own properties and
// dependencyManagement. Returned errors are keyed by input path.
func ResolvePOMFiles(files map[string][]byte) (map[string]Result, map[string]error) {
	results := make(map[string]Result, len(files))
	errs := make(map[string]error)
	models := make(map[string]*mavenModel, len(files))
	byCoord := make(map[string]*mavenModel, len(files))

	paths := make([]string, 0, len(files))
	for path, content := range files {
		paths = append(paths, path)
		raw, err := parseMavenPOM(content)
		if err != nil {
			errs[path] = err
			continue
		}
		m := &mavenModel{path: path, raw: raw}
		models[path] = m
		byCoord[mavenNaiveKey(raw)] = m
	}
	sort.Strings(paths)

	var resolve func(m *mavenModel)
	var resolveManaged func(m *mavenModel)
	resolveManaged = func(m *mavenModel) {
		m.managed = map[string]mavenResolvedDep{}
		if m.parent != nil {
			resolveManaged(m.parent)
			for k, v := range m.parent.managed {
				m.managed[k] = v
			}
		}
		for _, dep := range m.raw.DependencyManagement {
			gid := resolvePOMText(strings.TrimSpace(dep.GroupID), m.props)
			aid := resolvePOMText(strings.TrimSpace(dep.ArtifactID), m.props)
			ver := resolvePOMText(strings.TrimSpace(dep.Version), m.props)
			if gid == "" || aid == "" || strings.Contains(gid, "${") || strings.Contains(aid, "${") {
				continue
			}
			if ver == "" || strings.Contains(ver, "${") {
				continue
			}
			m.managed[gid+":"+aid] = mavenResolvedDep{
				GroupID: gid, ArtifactID: aid, Version: ver,
				Scope: strings.TrimSpace(dep.Scope), Optional: strings.EqualFold(strings.TrimSpace(dep.Optional), "true"),
			}
		}
	}
	resolve = func(m *mavenModel) {
		if m.resolved || m.resolving {
			return
		}
		m.resolving = true
		defer func() { m.resolving = false }()
		parentKey := mavenCoordinateKey(m.raw.ParentGroupID, m.raw.ParentArtifactID, m.raw.ParentVersion)
		if m.raw.ParentArtifactID != "" {
			if parent, ok := byCoord[parentKey]; ok && parent != m {
				resolve(parent)
				m.parent = parent
			}
		}
		m.props = map[string]string{}
		if m.parent != nil {
			for k, v := range m.parent.props {
				m.props[k] = v
			}
			m.licenses = append(m.licenses, m.parent.licenses...)
		}
		for k, v := range m.raw.Properties {
			m.props[k] = v
		}
		group := strings.TrimSpace(m.raw.GroupID)
		if group == "" && m.parent != nil {
			group = m.parent.group
		}
		if group == "" {
			group = strings.TrimSpace(m.raw.ParentGroupID)
		}
		version := strings.TrimSpace(m.raw.Version)
		if version == "" && m.parent != nil {
			version = m.parent.version
		}
		if version == "" {
			version = strings.TrimSpace(m.raw.ParentVersion)
		}
		m.props["project.groupId"] = group
		m.props["pom.groupId"] = group
		m.props["project.artifactId"] = strings.TrimSpace(m.raw.ArtifactID)
		m.props["pom.artifactId"] = strings.TrimSpace(m.raw.ArtifactID)
		m.props["project.version"] = version
		m.props["pom.version"] = version
		m.props["project.parent.groupId"] = strings.TrimSpace(m.raw.ParentGroupID)
		m.props["project.parent.artifactId"] = strings.TrimSpace(m.raw.ParentArtifactID)
		m.props["project.parent.version"] = strings.TrimSpace(m.raw.ParentVersion)
		m.group = resolvePOMText(group, m.props)
		m.artifact = resolvePOMText(strings.TrimSpace(m.raw.ArtifactID), m.props)
		m.version = resolvePOMText(version, m.props)
		for _, lic := range m.raw.Licenses {
			if n := NormalizeSPDXLicense(lic.Name); n != "" {
				m.licenses = append(m.licenses, n)
			}
		}
		resolveManaged(m)
		m.resolved = true
	}

	for _, path := range paths {
		if _, ok := models[path]; !ok {
			continue
		}
		m := models[path]
		resolve(m)
		result := Result{Supported: true, Parser: ParserVersion}
		dedup := map[string]ParsedDependency{}
		for _, dep := range m.raw.Dependencies {
			gid := resolvePOMText(strings.TrimSpace(dep.GroupID), m.props)
			aid := resolvePOMText(strings.TrimSpace(dep.ArtifactID), m.props)
			ver := resolvePOMText(strings.TrimSpace(dep.Version), m.props)
			if gid == "" || aid == "" || strings.Contains(gid, "${") || strings.Contains(aid, "${") {
				addWarning(&result.Warnings, "skipped pom.xml dependency with missing or unresolved coordinates")
				continue
			}
			rawVersion := strings.TrimSpace(dep.Version)
			if ver == "" || strings.Contains(ver, "${") {
				if managed, ok := m.managed[gid+":"+aid]; ok {
					ver = managed.Version
				}
			}
			if ver == "" || strings.Contains(ver, "${") {
				addWarning(&result.Warnings, "skipped pom.xml dependency %s:%s with missing or unresolved version %q", gid, aid, rawVersion)
				continue
			}
			scope := ScopeRuntime
			scopeRaw := strings.TrimSpace(dep.Scope)
			optional := strings.EqualFold(strings.TrimSpace(dep.Optional), "true")
			if managed, ok := m.managed[gid+":"+aid]; ok && rawVersion == "" {
				if scopeRaw == "" {
					scopeRaw = managed.Scope
				}
				if strings.TrimSpace(dep.Optional) == "" && managed.Optional {
					optional = true
				}
			}
			switch strings.ToLower(scopeRaw) {
			case "test":
				scope = ScopeDevelopment
			case "provided", "system":
				scope = ScopeOptional
			}
			if optional {
				scope = ScopeOptional
			}
			canon := gid + ":" + aid + "@" + ver
			if _, exists := dedup[canon]; exists {
				continue
			}
			ev := stringMap("format", "pom-xml")
			if len(m.licenses) > 0 {
				ev["license"] = m.licenses[0]
			}
			dedup[canon] = ParsedDependency{
				Ecosystem:       packageurl.TypeMaven,
				Namespace:       gid,
				Name:            aid,
				Version:         ver,
				ResolvedVersion: ver,
				Relationship:    RelationshipDirect,
				Scope:           scope,
				Requirement:     rawVersion,
				Locator:         gid + ":" + aid,
				Evidence:        ev,
			}
		}
		out := make([]ParsedDependency, 0, len(dedup))
		for _, d := range dedup {
			out = append(out, d)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Namespace != out[j].Namespace {
				return out[i].Namespace < out[j].Namespace
			}
			if out[i].Name != out[j].Name {
				return out[i].Name < out[j].Name
			}
			return out[i].Version < out[j].Version
		})
		result.Dependencies = out
		normalized, err := normalizeDependencies(result.Dependencies)
		if err != nil {
			errs[path] = fmt.Errorf("parse pom.xml: %w", err)
			continue
		}
		result.Dependencies = normalized
		results[path] = result
	}
	return results, errs
}

func parsePomXML(content []byte) (Result, error) {
	results, errs := ResolvePOMFiles(map[string][]byte{"pom.xml": content})
	if err := errs["pom.xml"]; err != nil {
		return Result{Supported: true}, err
	}
	res, ok := results["pom.xml"]
	if !ok {
		return Result{Supported: true}, fmt.Errorf("pom.xml parse produced no result")
	}
	return res, nil
}
