package deps

import "testing"

func TestParseYarnClassicAliasResolvesRealPackage(t *testing.T) {
	lock := `# yarn lockfile v1

"@typescript-eslint/parser-v2@npm:@typescript-eslint/parser@^2.26.0":
  version "2.34.0"
  resolved "https://registry.yarnpkg.com/@typescript-eslint/parser/-/parser-2.34.0.tgz#abc"
  integrity sha512-alias

"prettier-2@npm:prettier@^2":
  version "2.8.8"
  resolved "https://registry.yarnpkg.com/prettier/-/prettier-2.8.8.tgz#def"
  integrity sha512-alias2
`
	res, err := Parse("yarn.lock", []byte(lock))
	if err != nil || !res.Supported {
		t.Fatalf("Parse yarn alias: supported=%t err=%v", res.Supported, err)
	}
	if len(res.Dependencies) != 2 {
		t.Fatalf("deps = %+v, want 2", res.Dependencies)
	}
	names := map[string]string{}
	for _, d := range res.Dependencies {
		name := d.Name
		if d.Namespace != "" {
			name = d.Namespace + "/" + d.Name
		}
		names[name] = d.Version
	}
	if names["@typescript-eslint/parser"] != "2.34.0" || names["prettier"] != "2.8.8" {
		t.Fatalf("alias names = %+v, want real package names", names)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
}
