package deps

import (
	"testing"
)

func TestParseNixFlakeLock(t *testing.T) {
	content := []byte(`{
  "version": 7,
  "root": "root",
  "nodes": {
    "root": {"inputs": {"nixpkgs": "nixpkgs", "local": "local"}},
    "nixpkgs": {
      "locked": {
        "type": "github",
        "owner": "NixOS",
        "repo": "nixpkgs",
        "rev": "abcdef1234567890",
        "narHash": "sha256-xyz="
      }
    },
    "local": {
      "locked": {"type": "path", "path": "./sub"}
    }
  }
}`)
	result, err := Parse("flake.lock", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Dependencies) != 1 {
		t.Fatalf("deps=%+v warnings=%v", result.Dependencies, result.Warnings)
	}
	dep := findPURL(t, result, "pkg:nix/NixOS/nixpkgs@abcdef1234567890")
	if dep.Integrity != "sha256-xyz=" {
		t.Fatalf("nixpkgs=%+v", dep)
	}
	if _, err := Parse("flake.lock", []byte(`{"root":"root","nodes":{"root":{}}}`)); err == nil {
		t.Fatal("expected empty flake.lock to fail")
	}
}

func TestParseCondaLockAndEnvironment(t *testing.T) {
	lock := []byte(`version: 1
package:
- name: numpy
  version: 1.26.4
  manager: conda
  platform: linux-64
  category: main
  hash:
    sha256: deadbeef
- name: requests
  version: 2.31.0
  manager: pip
  platform: linux-64
  category: dev
`)
	res, err := Parse("conda-lock.yml", lock)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dependencies) != 2 {
		t.Fatalf("deps=%+v", res.Dependencies)
	}
	findPURL(t, res, "pkg:conda/numpy@1.26.4")
	req := findPURL(t, res, "pkg:pypi/requests@2.31.0")
	if req.Scope != ScopeDevelopment {
		t.Fatalf("expected dev scope, got %+v", req)
	}

	env := []byte(`name: app
dependencies:
  - python=3.12.2
  - scipy>=1.11
  - pip:
    - flask==3.0.2
`)
	res, err = Parse("environment.yml", env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dependencies) != 3 {
		t.Fatalf("deps=%+v", res.Dependencies)
	}
	findPURL(t, res, "pkg:conda/python@3.12.2")
	scipy := findPURL(t, res, "pkg:conda/scipy")
	if scipy.Version != "" || scipy.Requirement != ">=1.11" {
		t.Fatalf("expected unpinned scipy requirement, got %+v", scipy)
	}
	findPURL(t, res, "pkg:pypi/flask@3.0.2")
}

func TestParseCPANFileSnapshot(t *testing.T) {
	content := []byte(`# carton snapshot format: version 1.0
DISTRIBUTIONS
  Mojolicious-9.35
    pathname: S/SR/SRI/Mojolicious-9.35.tar.gz
    provides:
      Mojolicious 9.35
  JSON-4.10
    pathname: I/IS/ISHIGAKI/JSON-4.10.tar.gz
`)
	res, err := Parse("cpanfile.snapshot", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dependencies) != 2 {
		t.Fatalf("deps=%+v", res.Dependencies)
	}
	findPURL(t, res, "pkg:cpan/Mojolicious@9.35")
	findPURL(t, res, "pkg:cpan/JSON@4.10")
	if _, err := Parse("cpanfile.snapshot", []byte("# empty\n")); err == nil {
		t.Fatal("expected empty cpanfile.snapshot to fail")
	}
}

func TestParseBazelModuleLock(t *testing.T) {
	content := []byte(`{
  "lockFileVersion": 11,
  "registryFileHashes": {
    "https://bcr.bazel.build/modules/abseil-cpp/20240116.1/MODULE.bazel": "sha256:aaa",
    "https://bcr.bazel.build/modules/protobuf/27.0/MODULE.bazel": "sha256:bbb",
    "https://bcr.bazel.build/modules/abseil-cpp/20240116.1/source.json": "sha256:ccc"
  }
}`)
	res, err := Parse("MODULE.bazel.lock", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dependencies) != 2 {
		t.Fatalf("deps=%+v", res.Dependencies)
	}
	findPURL(t, res, "pkg:bazel/abseil-cpp@20240116.1")
	findPURL(t, res, "pkg:bazel/protobuf@27.0")
	if _, err := Parse("MODULE.bazel.lock", []byte(`{"lockFileVersion":11,"registryFileHashes":{}}`)); err == nil {
		t.Fatal("expected empty MODULE.bazel.lock to fail")
	}
}

func TestParseSBTBuild(t *testing.T) {
	content := []byte(`name := "demo"
// "com.ignored" % "commented" % "1.0.0"
libraryDependencies ++= Seq(
  "org.typelevel" %% "cats-core" % "2.10.0",
  "org.scalatest" %% "scalatest" % "3.2.18" % Test,
  "com.typesafe.akka" % "akka-actor" % "2.6.20"
)
`)
	res, err := Parse("build.sbt", content)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dependencies) != 3 {
		t.Fatalf("deps=%+v", res.Dependencies)
	}
	findPURL(t, res, "pkg:maven/org.typelevel/cats-core@2.10.0")
	st := findPURL(t, res, "pkg:maven/org.scalatest/scalatest@3.2.18")
	if st.Scope != ScopeTest {
		t.Fatalf("expected test scope, got %+v", st)
	}
	findPURL(t, res, "pkg:maven/com.typesafe.akka/akka-actor@2.6.20")
}

func TestMobileCorpusFullAndIncrementalParity(t *testing.T) {
	// P30-07 pinned mobile corpus cases (CocoaPods Podfile.lock + Carthage Cartfile.resolved)
	// plus deterministic repeat-parse parity check.
	podfile := []byte(`PODS:
  - Alamofire (5.9.1)
  - SDWebImage (5.19.1)
  - SnapKit (5.7.1)
DEPENDENCIES:
  - Alamofire (~> 5.9)
  - SDWebImage
  - SnapKit
COCOAPODS: 1.15.2
`)
	cartfile := []byte(`github "Alamofire/Alamofire" "5.9.1"
github "ReactiveCocoa/ReactiveSwift" "7.1.1"
git "https://github.com/realm/realm-swift.git" "v10.49.2"
`)
	firstPod, err := Parse("ios/Podfile.lock", podfile)
	if err != nil {
		t.Fatal(err)
	}
	secondPod, err := Parse("ios/Podfile.lock", podfile)
	if err != nil {
		t.Fatal(err)
	}
	if len(firstPod.Dependencies) != 3 || len(secondPod.Dependencies) != 3 {
		t.Fatalf("podfile counts=%d/%d", len(firstPod.Dependencies), len(secondPod.Dependencies))
	}
	for i := range firstPod.Dependencies {
		if firstPod.Dependencies[i].PURL != secondPod.Dependencies[i].PURL {
			t.Fatalf("podfile nondeterministic at %d: %s vs %s", i, firstPod.Dependencies[i].PURL, secondPod.Dependencies[i].PURL)
		}
	}
	firstCart, err := Parse("ios/Cartfile.resolved", cartfile)
	if err != nil {
		t.Fatal(err)
	}
	if len(firstCart.Dependencies) != 3 {
		t.Fatalf("cartfile count=%d", len(firstCart.Dependencies))
	}
	findPURL(t, firstCart, "pkg:carthage/Alamofire/Alamofire@5.9.1")
	findPURL(t, firstCart, "pkg:carthage/ReactiveCocoa/ReactiveSwift@7.1.1")
}
