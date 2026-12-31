package ciscan

import "testing"

func TestSupportedDependencyFileWave1CParsers(t *testing.T) {
	files := map[string]string{
		"Package.resolved":     "lockfile",
		"mix.lock":             "lockfile",
		"conan.lock":           "lockfile",
		"Manifest.toml":        "lockfile",
		"renv.lock":            "lockfile",
		"cabal.project.freeze": "lockfile",
		"cabal.config":         "lockfile",
		"stack.yaml.lock":      "lockfile",
		"Chart.lock":           "lockfile",
		"Podfile.lock":         "lockfile",
		"Cartfile.resolved":    "lockfile",
	}
	for name, want := range files {
		got, ok := supportedDependencyFile(name)
		if !ok || got != want {
			t.Errorf("supportedDependencyFile(%q)=(%q,%v), want (%q,true)", name, got, ok, want)
		}
	}
}
