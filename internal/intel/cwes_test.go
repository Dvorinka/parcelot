package intel

import (
	"slices"
	"testing"
)

func TestParseCWEsFromAdvisorySources(t *testing.T) {
	t.Run("kev", func(t *testing.T) {
		doc := `{"title":"CISA Catalog","catalogVersion":"2026.12.29","dateReleased":"2026-12-29T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-12345","vendorProject":"V","product":"P","vulnerabilityName":"N","shortDescription":"D","dateAdded":"2026-12-01","dueDate":"2026-12-20","requiredAction":"Patch","cwes":["CWE-79","cwe_89","CWE-79","bogus"]}]}`
		items, _, err := ParseKEV([]byte(doc))
		if err != nil {
			t.Fatalf("ParseKEV: %v", err)
		}
		if want := []string{"CWE-79", "CWE-89"}; !slices.Equal(items[0].CWEs, want) {
			t.Fatalf("KEV CWEs = %v, want %v", items[0].CWEs, want)
		}
	})

	t.Run("ghsa", func(t *testing.T) {
		doc := `[{"ghsa_id":"GHSA-2222-3333-4444","cve_id":"CVE-2026-12345","summary":"XSS","description":"desc","severity":"high","published_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-02T00:00:00Z","cwes":["CWE-79"],"identifiers":[{"type":"GHSA","value":"GHSA-2222-3333-4444"}],"vulnerabilities":[{"package":{"ecosystem":"npm","name":"pkg"}}]}]`
		items, _, err := ParseGHSA([]byte(doc), 100)
		if err != nil {
			t.Fatalf("ParseGHSA: %v", err)
		}
		if want := []string{"CWE-79"}; !slices.Equal(items[0].CWEs, want) {
			t.Fatalf("GHSA CWEs = %v, want %v", items[0].CWEs, want)
		}
		objDoc := `[{"ghsa_id":"GHSA-3333-4444-5555","cve_id":"CVE-2026-54321","summary":"Y","severity":"high","cwes":[{"cwe_id":"CWE-79","name":"XSS"}],"vulnerabilities":[{"package":{"ecosystem":"npm","name":"pkg"}}]}]`
		objItems, _, err := ParseGHSA([]byte(objDoc), 100)
		if err != nil {
			t.Fatalf("ParseGHSA object CWEs: %v", err)
		}
		if len(objItems) != 1 || len(objItems[0].CWEs) != 1 || objItems[0].CWEs[0] != "CWE-79" {
			t.Fatalf("GHSA object CWEs = %+v", objItems)
		}
	})

	t.Run("osv", func(t *testing.T) {
		zipBytes := buildZipArchive(t, map[string]string{
			"Go/GO-2026-12345.json": `{"schema_version":"1.6.0","id":"GO-2026-12345","modified":"2026-12-05T10:00:00Z","summary":"Issue","database_specific":{"cwe_ids":["CWE-400","CWE-20"]},"affected":[{"package":{"ecosystem":"Go","name":"example.com/pkg"},"database_specific":{"cwes":["CWE-400"]}}]}`,
		})
		items, _, err := ParseOSV(zipBytes, 100)
		if err != nil {
			t.Fatalf("ParseOSV: %v", err)
		}
		if want := []string{"CWE-20", "CWE-400"}; !slices.Equal(items[0].CWEs, want) {
			t.Fatalf("OSV CWEs = %v, want %v", items[0].CWEs, want)
		}
	})

	t.Run("nvd", func(t *testing.T) {
		doc := `{"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-29T10:00:00Z","totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-12345","vulnStatus":"Analyzed","published":"2026-12-01T00:00:00Z","lastModified":"2026-12-02T00:00:00Z","descriptions":[{"lang":"en","value":"Example issue"}],"weaknesses":[{"description":[{"lang":"en","value":"CWE-79"}]},{"description":[{"lang":"en","value":"NVD-CWE-Other"}]}]}}]}`
		items, _, err := ParseNVD([]byte(doc), 100)
		if err != nil {
			t.Fatalf("ParseNVD: %v", err)
		}
		if want := []string{"CWE-79"}; !slices.Equal(items[0].CWEs, want) {
			t.Fatalf("NVD CWEs = %v, want %v", items[0].CWEs, want)
		}
	})
}
