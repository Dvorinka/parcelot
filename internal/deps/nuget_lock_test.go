package deps

import "testing"

func TestParseNuGetLockSupportsResolvedAndMultipleFrameworks(t *testing.T) {
	lock := []byte(`{
  "version": 1,
  "dependencies": {
    ".NETFramework,Version=v4.6": {
      "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.3", "contentHash": "abc"},
      "Legacy.Package": {"type": "Transitive", "resolvedVersion": "1.2.3", "contentHash": "def"}
    },
    "net8.0": {
      "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.1", "contentHash": "ghi"},
      "System.Text.Json": {"type": "Transitive", "resolved": "8.0.0", "contentHash": "jkl"}
    }
  }
}`)
	res, err := Parse("packages.lock.json", lock)
	if err != nil || !res.Supported {
		t.Fatalf("Parse packages.lock.json: supported=%t err=%v", res.Supported, err)
	}
	if len(res.Dependencies) != 4 {
		t.Fatalf("deps = %+v, want 4 across frameworks", res.Dependencies)
	}
	byKey := map[string]ParsedDependency{}
	for _, dep := range res.Dependencies {
		byKey[dep.Locator] = dep
	}
	if got := byKey["Newtonsoft.Json@12.0.3"]; got.Version != "12.0.3" || got.PURL != "pkg:nuget/Newtonsoft.Json@12.0.3" {
		t.Fatalf("Newtonsoft 12 entry = %+v", got)
	}
	if got := byKey["Legacy.Package@1.2.3"]; got.Version != "1.2.3" {
		t.Fatalf("resolvedVersion fallback = %+v", got)
	}
}
