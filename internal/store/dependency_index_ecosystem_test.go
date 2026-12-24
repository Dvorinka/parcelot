package store

import "testing"

// The index filter must accept every ecosystem the parsers can write.
func TestDependencyIndexAcceptsParserEcosystems(t *testing.T) {
	for _, eco := range []string{"", "npm", "golang", "pypi", "cargo", "maven", "gem", "composer", "nuget", "pub", "docker", "githubactions", "terraform"} {
		if !validDependencyIndexEcosystem(eco) {
			t.Errorf("ecosystem %q rejected", eco)
		}
	}
	if validDependencyIndexEcosystem("bogus") {
		t.Error("unknown ecosystem accepted")
	}
}
