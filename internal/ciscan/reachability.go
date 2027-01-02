package ciscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dvorinka/parcelot/internal/scanner/evidence"
)

const (
	maxReachabilityFiles     = 2000
	maxReachabilityFileBytes = 1 << 20
	maxEvidenceBytes         = 16 << 20
)

// govulncheck stream objects emitted with `govulncheck -json`.
type govulncheckFinding struct {
	OSV   string `json:"osv"`
	Trace []struct {
		Version  string `json:"version"`
		Module   string `json:"module"`
		Package  string `json:"package"`
		Function string `json:"function"`
	} `json:"trace"`
}

type govKey struct{ id, module, version string }

func govModuleKey(id, module, version string) govKey {
	// govulncheck uses v-prefixed stdlib releases, Parcelot uses Go release numbers.
	if module == "stdlib" {
		version = strings.TrimPrefix(version, "v")
	}
	return govKey{id, module, version}
}

// ParseGovulncheckJSON provides an advisory summary. Per-finding annotation
// additionally scopes the affected frame to its module and version.
func ParseGovulncheckJSON(data []byte) map[string]string {
	out := map[string]string{}
	trace, err := parseGovulncheck(data)
	if err != nil {
		return out
	}
	for k, cls := range trace {
		if stronger(cls, out[k.id]) {
			out[k.id] = cls
		}
	}
	return out
}

func stronger(cls, current string) bool {
	return cls != "" && (current == "" || cls == evidence.ReachabilityReachable || current == evidence.ReachabilityUnreachable)
}

func parseGovulncheck(data []byte) (map[govKey]string, error) {
	out := map[govKey]string{}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var obj struct {
			OSV     json.RawMessage    `json:"osv"`
			Finding govulncheckFinding `json:"finding"`
		}
		if err := dec.Decode(&obj); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, errors.New("invalid govulncheck JSON stream")
		}
		f := obj.Finding
		if f.OSV == "" {
			if id := osvID(obj.OSV); id != "" {
				out[govKey{id: id}] = evidence.ReachabilityUnreachable
			}
			continue
		}
		if len(f.Trace) == 0 {
			continue
		}
		frame := f.Trace[0]
		key := govModuleKey(f.OSV, frame.Module, frame.Version)
		cls := evidence.ReachabilityImported
		if strings.TrimSpace(frame.Function) != "" {
			cls = evidence.ReachabilityReachable
		} else if frame.Package == "" {
			continue
		}
		if stronger(cls, out[key]) {
			out[key] = cls
		}
	}
}

func govClass(f Finding, trace map[govKey]string) string {
	if NormalizeEcosystemName(f.Ecosystem) != "golang" || f.PackageName == "" {
		return ""
	}
	var best string
	for _, id := range append([]string{f.VulnerabilityID}, f.Aliases...) {
		cls := trace[govModuleKey(id, f.PackageName, f.PackageVersion)]
		if stronger(cls, best) {
			best = cls
		}
	}
	return best
}

func osvID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var asString string
	if json.Unmarshal(raw, &asString) == nil {
		return asString
	}
	var asObject struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &asObject) == nil {
		return asObject.ID
	}
	return ""
}

func loadEvidenceFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular evidence file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxEvidenceBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEvidenceBytes {
		return nil, errors.New("reachability evidence exceeds 16 MiB")
	}
	return data, nil
}

var (
	jsImportRe = regexp.MustCompile(`(?:import\s+(?:[^'"]*?\sfrom\s*)?|export\s+[^'"]*?\sfrom\s*|require\s*\(|import\s*\()\s*['"]([^'"]+)['"]`)
	pyImportRe = regexp.MustCompile(`(?m)^[ \t]*(?:from\s+([\w.]+)\s+import\b|import\s+([^\n#;]+))`)
)

type workspaceImports struct {
	goImported     map[string]bool // import paths
	goCalled       map[string]bool // import paths with a selector call site
	goFilesScanned int
	jsModules      map[string]bool
	jsFilesScanned int
	pyModules      map[string]bool // root module names
	pyFilesScanned int
}

func (w *workspaceImports) scan(root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			parts := strings.Split(relSlash, "/")
			for _, seg := range parts {
				if defaultSkippedDirs[seg] || seg == ".git" || seg == "node_modules" || seg == "vendor" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		isGo := ext == ".go"
		isJS := ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs"
		isPy := ext == ".py"
		// ponytail: test files excluded from Go evidence; upgrade only if test-only reachability matters.
		if isGo && strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		if !isGo && !isJS && !isPy {
			return nil
		}
		total := w.goFilesScanned + w.jsFilesScanned + w.pyFilesScanned
		if total >= maxReachabilityFiles {
			return filepath.SkipAll
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > maxReachabilityFileBytes {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		switch {
		case isGo:
			w.goFilesScanned++
			scanGoFile(raw, w)
		case isJS:
			w.jsFilesScanned++
			for _, m := range jsImportRe.FindAllSubmatch(raw, -1) {
				w.jsModules[string(m[1])] = true
			}
		case isPy:
			w.pyFilesScanned++
			for _, m := range pyImportRe.FindAllSubmatch(raw, -1) {
				cand := string(m[1])
				if cand == "" {
					cand = string(m[2])
				}
				for _, part := range strings.Split(cand, ",") {
					part = strings.TrimSpace(part)
					if fields := strings.Fields(part); len(fields) > 0 {
						part = fields[0]
					}
					if part != "" {
						rootMod := strings.Split(part, ".")[0]
						w.pyModules[rootMod] = true
						w.pyModules[part] = true
					}
				}
			}
		}
		return nil
	})
}

func scanGoFile(raw []byte, w *workspaceImports) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", raw, 0)
	if err != nil {
		return
	}
	aliasToPath := map[string]string{}
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		w.goImported[p] = true
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(p, "/")
			alias = parts[len(parts)-1]
		}
		if alias != "." && alias != "_" {
			aliasToPath[alias] = p
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if p, ok := aliasToPath[ident.Name]; ok {
			w.goCalled[p] = true
		}
		return true
	})
}

func boolPtr(v bool) *bool { return &v }

func setReachability(f *Finding, reach, source string) {
	f.Called = nil
	f.Reachability = reach
	f.ReachabilitySource = source
	switch reach {
	case evidence.ReachabilityReachable:
		f.Called = boolPtr(true)
	case evidence.ReachabilityUnreachable:
		f.Called = boolPtr(false)
	}
}

// AnnotateReachability classifies findings in place. govulncheck data (when
// supplied) wins; otherwise static import analysis over root is used. When no
// evidence is available findings stay "unknown" (fail-closed, never guessed).
func AnnotateReachability(root string, findings []Finding, govulncheckData []byte) []Finding {
	gov, _ := parseGovulncheck(govulncheckData)
	return annotateStatic(root, findings, gov)
}

func annotateStatic(root string, findings []Finding, gov map[govKey]string) []Finding {
	ws := &workspaceImports{
		goImported: map[string]bool{}, goCalled: map[string]bool{},
		jsModules: map[string]bool{}, pyModules: map[string]bool{},
	}
	if root != "" && len(findings) > 0 {
		ws.scan(root)
	}
	for i := range findings {
		f := &findings[i]
		// Incremental scans may reuse package matches, never prior trace evidence.
		f.SourceProvenance = nil
		f.ReachabilityTier = "dependency"
		if cls := govClass(*f, gov); cls != "" {
			setReachability(f, cls, "govulncheck")
			if cls == evidence.ReachabilityReachable {
				f.ReachabilityTier = "symbol"
			}
			continue
		}
		eco := NormalizeEcosystemName(f.Ecosystem)
		switch eco {
		case "golang", "go":
			if ws.goFilesScanned == 0 {
				setReachability(f, evidence.ReachabilityUnknown, "")
				continue
			}
			matched, called := matchGoPackage(f.PackageName, ws)
			switch {
			case called:
				setReachability(f, evidence.ReachabilityReachable, "ast-go")
			case matched:
				setReachability(f, evidence.ReachabilityImported, "ast-go")
			default:
				setReachability(f, evidence.ReachabilityUnreachable, "ast-go")
			}
		case "npm":
			if ws.jsFilesScanned == 0 {
				setReachability(f, evidence.ReachabilityUnknown, "")
				continue
			}
			if matchJSModule(f.PackageName, ws.jsModules) {
				// Static import edges only: never claim reachable without a call.
				setReachability(f, evidence.ReachabilityImported, "ast-js")
			} else {
				setReachability(f, evidence.ReachabilityUnreachable, "ast-js")
			}
		case "pypi":
			if ws.pyFilesScanned == 0 {
				setReachability(f, evidence.ReachabilityUnknown, "")
				continue
			}
			if matchPyModule(f.PackageName, ws.pyModules) {
				setReachability(f, evidence.ReachabilityImported, "ast-py")
			} else {
				setReachability(f, evidence.ReachabilityUnreachable, "ast-py")
			}
		default:
			setReachability(f, evidence.ReachabilityUnknown, "")
		}
	}
	return findings
}

func matchGoPackage(pkg string, ws *workspaceImports) (matched, called bool) {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return false, false
	}
	for p := range ws.goImported {
		if p == pkg || strings.HasPrefix(p, pkg+"/") || strings.HasPrefix(pkg, p+"/") {
			matched = true
			break
		}
	}
	if !matched {
		return false, false
	}
	for p := range ws.goCalled {
		if p == pkg || strings.HasPrefix(p, pkg+"/") || strings.HasPrefix(pkg, p+"/") {
			called = true
			break
		}
	}
	return matched, called
}

func matchJSModule(name string, mods map[string]bool) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for m := range mods {
		if m == name || strings.HasPrefix(m, name+"/") {
			return true
		}
		// Scoped packages: @scope/name matched by full specifier above.
	}
	return false
}

func matchPyModule(name string, mods map[string]bool) bool {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	if normalized == "" {
		return false
	}
	if mods[normalized] || mods[strings.Split(normalized, ".")[0]] {
		return true
	}
	for m := range mods {
		if m == name || strings.HasPrefix(m, normalized+".") {
			return true
		}
	}
	return false
}
