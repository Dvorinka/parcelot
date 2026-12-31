package deps

import (
	"strings"
	"testing"
)

func TestParseSwiftPackageResolved(t *testing.T) {
	v2 := []byte(`{
  "originHash": "abc",
  "pins": [
    {
      "identity": "alamofire",
      "kind": "remoteSourceControl",
      "location": "https://github.com/Alamofire/Alamofire.git",
      "state": {"revision": "abc123", "version": "5.8.1"}
    },
    {
      "identity": "localpkg",
      "kind": "localSourceControl",
      "location": "/tmp/localpkg",
      "state": {"revision": "def", "version": "1.0.0"}
    },
    {
      "identity": "mainbranch",
      "kind": "remoteSourceControl",
      "location": "https://github.com/example/mainbranch.git",
      "state": {"branch": "main", "revision": "ghi"}
    }
  ],
  "version": 2
}`)
	result, err := Parse("Package.resolved", v2)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Supported || len(result.Dependencies) != 1 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	dep := findPURL(t, result, "pkg:swift/github.com/Alamofire/Alamofire@5.8.1")
	if dep.Namespace != "github.com/Alamofire" || dep.Name != "Alamofire" || dep.Version != "5.8.1" {
		t.Fatalf("swift dep=%+v", dep)
	}
	if !strings.Contains(joinedWarnings(result), "localSourceControl") ||
		!strings.Contains(joinedWarnings(result), "tracks branch") {
		t.Fatalf("warnings=%v", result.Warnings)
	}

	v1 := []byte(`{
  "object": {
    "pins": [
      {
        "package": "swift-nio",
        "repositoryURL": "https://github.com/apple/swift-nio.git",
        "state": {"revision": "rev", "version": "2.65.0"}
      }
    ]
  },
  "version": 1
}`)
	result, err = Parse("MyApp.xcworkspace/xcshareddata/swiftpm/Package.resolved", v1)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 1 || result.Dependencies[0].PURL != "pkg:swift/github.com/apple/swift-nio@2.65.0" {
		t.Fatalf("v1 deps=%+v", result.Dependencies)
	}

	if _, err := Parse("Package.resolved", []byte("not json")); err == nil {
		t.Fatal("expected malformed Package.resolved to fail")
	}
}

func TestParseMixLock(t *testing.T) {
	content := []byte(`%{
  "castore": {:hex, :castore, "1.0.5", "sha256", [:mix], [], "hexpm", "hash"},
  "jason": {:hex, :jason, "1.4.1", "sha256", [:mix], [], "hexpm", "hash"},
  "local_dep": {:path, "../local_dep"},
  "git_dep": {:git, "https://example.com/repo.git", "abc", [branch: "main"]}
}
`)
	result, err := Parse("mix.lock", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 2 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	if dep := findPURL(t, result, "pkg:hex/jason@1.4.1"); dep.Name != "jason" {
		t.Fatalf("jason=%+v", dep)
	}
	if !strings.Contains(joinedWarnings(result), "local_dep") || !strings.Contains(joinedWarnings(result), "git_dep") {
		t.Fatalf("warnings=%v", result.Warnings)
	}
	if _, err := Parse("mix.lock", []byte(`%{"bad": {}}`)); err == nil {
		t.Fatal("expected empty mix.lock to fail")
	}
}

func TestParseConanLock(t *testing.T) {
	v2 := []byte(`{
  "version": "0.5",
  "requires": ["zlib/1.3.1#rev%1710000000", "fmt/10.2.1"],
  "build_requires": ["cmake/3.29.0"],
  "python_requires": ["pyreq/1.0.0"]
}`)
	result, err := Parse("conan.lock", v2)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 4 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	if dep := findPURL(t, result, "pkg:conan/zlib@1.3.1"); dep.Scope != ScopeRuntime {
		t.Fatalf("zlib=%+v", dep)
	}
	if dep := findPURL(t, result, "pkg:conan/cmake@3.29.0"); dep.Scope != ScopeBuild {
		t.Fatalf("cmake=%+v", dep)
	}

	v1 := []byte(`{
  "graph_lock": {
    "nodes": {
      "0": {"ref": "app/1.0"},
      "1": {"ref": "openssl/3.2.0#rev"}
    }
  },
  "version": "0.4"
}`)
	result, err = Parse("conan.lock", v1)
	if err != nil || len(result.Dependencies) != 2 {
		t.Fatalf("v1 deps=%+v err=%v", result.Dependencies, err)
	}
	if _, err := Parse("conan.lock", []byte(`{"requires":[]}`)); err == nil {
		t.Fatal("expected empty conan.lock to fail")
	}
}

func TestParseJuliaManifest(t *testing.T) {
	content := []byte(`# This file is machine-generated
julia_version = "1.10.0"
manifest_format = "2.0"

[[deps.JSON]]
deps = ["Dates", "Parsers"]
uuid = "682c06a0-de6a-54ab-a142-c8b1cf79cde6"
version = "0.21.4"

[[deps.StdlibFoo]]
uuid = "00000000-0000-0000-0000-000000000000"

[[deps.Example]]
uuid = "11111111-1111-1111-1111-111111111111"
version = "1.0.0"
`)
	result, err := Parse("Manifest.toml", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 2 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	dep := findPURL(t, result, "pkg:julia/JSON@0.21.4")
	if dep.Evidence["uuid"] == "" || dep.Evidence["format"] != "julia-manifest" {
		t.Fatalf("json=%+v", dep)
	}
	if _, err := Parse("Manifest.toml", []byte("not = [valid")); err == nil {
		t.Fatal("expected malformed Manifest.toml to fail")
	}
}

func TestParseRenvLock(t *testing.T) {
	content := []byte(`{
  "R": {"Version": "4.3.1"},
  "Packages": {
    "ggplot2": {"Package": "ggplot2", "Version": "3.4.4", "Source": "Repository", "Repository": "CRAN"},
    "mygithub": {"Package": "mygithub", "Version": "0.1.0", "Source": "GitHub"}
  }
}`)
	result, err := Parse("renv.lock", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 1 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	dep := findPURL(t, result, "pkg:cran/ggplot2@3.4.4")
	if dep.Evidence["repository"] != "CRAN" {
		t.Fatalf("ggplot2=%+v", dep)
	}
	if !strings.Contains(joinedWarnings(result), "mygithub") {
		t.Fatalf("warnings=%v", result.Warnings)
	}
	if _, err := Parse("renv.lock", []byte(`{"Packages":{}}`)); err == nil {
		t.Fatal("expected empty renv.lock to fail")
	}
}

func TestParseHaskellLockfiles(t *testing.T) {
	freeze := []byte("constraints: any.aeson ==2.1.2.1,\n             any.base ==4.17.2.0\n")
	result, err := Parse("cabal.project.freeze", freeze)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 2 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	if dep := findPURL(t, result, "pkg:hackage/aeson@2.1.2.1"); dep.Scope != ScopeRuntime {
		t.Fatalf("aeson=%+v", dep)
	}

	stack := []byte(`packages:
- completed:
    hackage: acme-missiles-0.3@sha256:abc,1234
    name: acme-missiles
    version: 0.3
  original:
    hackage: acme-missiles-0.3
snapshots:
- completed:
    sha256: def
    size: 1
    url: https://example.com/snapshot.tar.gz
`)
	result, err = Parse("stack.yaml.lock", stack)
	if err != nil || len(result.Dependencies) != 1 {
		t.Fatalf("stack deps=%+v err=%v", result.Dependencies, err)
	}
	if findPURL(t, result, "pkg:hackage/acme-missiles@0.3").Name != "acme-missiles" {
		t.Fatal("missing acme-missiles")
	}
	if _, err := Parse("cabal.project.freeze", []byte("-- nothing here\n")); err == nil {
		t.Fatal("expected empty cabal freeze to fail")
	}
}

func TestParseHelmChartLock(t *testing.T) {
	content := []byte(`dependencies:
- name: nginx
  repository: https://charts.bitnami.com/bitnami
  version: 15.0.0
- name: redis
  repository: https://charts.bitnami.com/bitnami
  version: 19.0.0
digest: sha256:abc
generated: "2026-01-01T00:00:00Z"
`)
	result, err := Parse("charts/app/Chart.lock", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 2 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	dep := findPURL(t, result, "pkg:helm/nginx@15.0.0")
	if dep.Evidence["repository"] != "https://charts.bitnami.com/bitnami" {
		t.Fatalf("nginx=%+v", dep)
	}
	if _, err := Parse("Chart.lock", []byte("dependencies: []\n")); err == nil {
		t.Fatal("expected empty Chart.lock to fail")
	}
}

func TestParseCocoaPodsAndCarthage(t *testing.T) {
	pods := []byte(`PODS:
  - Alamofire (5.8.1)
  - Firebase/CoreOnly (10.22.0):
    - FirebaseCore (= 10.22.0)
  - FirebaseCore (10.22.0)

DEPENDENCIES:
  - Alamofire
  - Firebase/CoreOnly

SPEC CHECKSUMS:
  Alamofire: abc
`)
	result, err := Parse("Podfile.lock", pods)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 3 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	if dep := findPURL(t, result, "pkg:cocoapods/Alamofire@5.8.1"); dep.Relationship != RelationshipDirect {
		t.Fatalf("alamofire=%+v", dep)
	}
	if dep := findPURL(t, result, "pkg:cocoapods/FirebaseCore@10.22.0"); dep.Relationship != RelationshipTransitive {
		t.Fatalf("firebase core=%+v", dep)
	}

	carthage := []byte(`github "Alamofire/Alamofire" "5.8.1"
git "https://github.com/apple/swift-log.git" "1.5.3"
binary "https://example.com/MyFramework.json" "2.0.0"
`)
	result, err = Parse("Cartfile.resolved", carthage)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 3 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	if dep := findPURL(t, result, "pkg:carthage/Alamofire/Alamofire@5.8.1"); dep.Namespace != "Alamofire" {
		t.Fatalf("alamofire=%+v", dep)
	}
	if _, err := Parse("Podfile.lock", []byte("PODS:\n  - broken\n")); err == nil {
		t.Fatal("expected podfile without pinned entries to fail")
	}
}
