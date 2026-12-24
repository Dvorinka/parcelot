package deps

import "testing"

// Multi-platform lockfiles repeat a gem once per platform. A repeat used to
// discard the whole lockfile, which reported vulnerable projects as clean.
func TestGemfileLockPlatformVariants(t *testing.T) {
	res, err := Parse("Gemfile.lock", []byte(`GEM
  remote: https://rubygems.org/
  specs:
    bcrypt (3.1.11)
    bcrypt (3.1.11-java)
    bcrypt (3.1.11-x64-mingw32)
    nokogiri (1.8.1)
      mini_portile2 (~> 2.3.0)
    nokogiri (1.8.1-x86-mingw32)
    google-protobuf (3.25.1)
    google-protobuf (3.23.4-java)

PLATFORMS
  java
  ruby

DEPENDENCIES
  bcrypt (~> 3.1.11)
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := map[string]string{}
	for _, d := range res.Dependencies {
		got[d.Locator] = d.Version
	}
	want := map[string]string{
		"bcrypt": "3.1.11", "nokogiri": "1.8.1",
		"google-protobuf": "3.25.1", "google-protobuf@3.23.4": "3.23.4",
	}
	if len(got) != len(want) {
		t.Fatalf("dependencies = %v, want %v", got, want)
	}
	for loc, ver := range want {
		if got[loc] != ver {
			t.Errorf("%s = %q, want %q", loc, got[loc], ver)
		}
	}
}
