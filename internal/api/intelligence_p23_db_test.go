//go:build dbtest

package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func p23ZipFixture(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestIntelligenceSourceExpansionLicenseProvenanceAndStaleStateDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-p23-dbtest-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)

	vulnZip := p23ZipFixture(t, map[string]string{
		"vulnrichment-develop/2025/32xxx/CVE-2025-32433.json": `{"cveMetadata":{"cveId":"CVE-2025-32433","state":"PUBLISHED","datePublished":"2025-04-15T00:00:00Z","dateUpdated":"2025-05-01T12:00:00Z"},"containers":{"cna":{"affected":[{"vendor":"Erlang","product":"Erlang/OTP"}],"descriptions":[{"lang":"en","value":"Erlang SSH issue"}],"problemTypes":[{"descriptions":[{"lang":"en","cweId":"CWE-288"}]}]},"adp":[{"title":"CISA ADP Vulnrichment","providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"}]}}}],"problemTypes":[{"descriptions":[{"lang":"en","cweId":"CWE-306"}]}]}]}}`,
	})
	npmZip := p23ZipFixture(t, map[string]string{
		"GHSA-2222-3333-4444.json": `{"id":"GHSA-2222-3333-4444","modified":"2026-01-02T00:00:00Z","summary":"npm issue","affected":[{"package":{"ecosystem":"npm","name":"example"}}]}`,
	})
	csafDoc := `{"document":{"csaf_version":"2.0","title":"ACME Advisory","tracking":{"id":"ACME-SA-2026-001","initial_release_date":"2026-01-01T00:00:00Z","current_release_date":"2026-01-02T00:00:00Z"},"references":[{"url":"https://advisories.example.invalid/ACME-SA-2026-001"}]},"vulnerabilities":[{"cve":"CVE-2026-9001","title":"Fixture issue","cwe":{"id":"CWE-79"},"notes":[{"text":"Patch now."}],"scores":[{"cvss_v3":{"baseScore":9.8,"baseSeverity":"critical"}}]}]}`

	mux := http.NewServeMux()
	mux.HandleFunc("/vulnrichment.zip", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(vulnZip) })
	mux.HandleFunc("/npm.zip", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(npmZip) })
	mux.HandleFunc("/csaf.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(csafDoc))
	})
	fixture := httptest.NewServer(mux)
	defer fixture.Close()

	cfg := &config.Config{
		Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080",
		IntelVulnrichmentURL: fixture.URL + "/vulnrichment.zip",
		IntelOSVNPMURL:       fixture.URL + "/npm.zip",
		IntelCSAFProviders: []intel.SourceDefinition{{
			Key: "csaf-acme", Name: "ACME CSAF", UpstreamURL: fixture.URL + "/csaf.json",
			License: "CC-BY-4.0", Attribution: "ACME PSIRT", RedistributionClass: intel.RedistributionAttribution,
			Transformer: intel.CSAFTransformer, NormalizationVersion: 1,
			Owner: "ACME PSIRT / Parcelot maintainers", FreshnessSLOHours: 24,
		}},
	}
	srv := New(cfg, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)

	// Listing seeds all configured sources with provenance metadata.
	rec := doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/sources", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /intelligence/sources = %d: %s", rec.Code, rec.Body.String())
	}
	var sourcesDoc struct {
		Sources []store.IntelligenceSource `json:"sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sourcesDoc); err != nil {
		t.Fatal(err)
	}
	byKey := map[string]store.IntelligenceSource{}
	for _, src := range sourcesDoc.Sources {
		byKey[src.Key] = src
	}
	for _, key := range []string{intel.VulnrichmentKey, intel.OSVNPMKey, intel.OSVMavenKey, "csaf-acme"} {
		src, ok := byKey[key]
		if !ok {
			t.Fatalf("source %s missing from listing; have %d sources", key, len(sourcesDoc.Sources))
		}
		if src.License == "" || src.Attribution == "" || src.RedistributionClass == "" || !src.Stale {
			t.Fatalf("source %s provenance/stale wrong: %+v", key, src)
		}
	}
	if byKey[intel.VulnrichmentKey].License != "CC0-1.0" || byKey["csaf-acme"].License != "CC-BY-4.0" {
		t.Fatalf("license metadata = vulnrichment %q csaf %q", byKey[intel.VulnrichmentKey].License, byKey["csaf-acme"].License)
	}

	// Sync the new sources through the real job path.
	for _, key := range []string{intel.VulnrichmentKey, intel.OSVNPMKey, "csaf-acme"} {
		if err := srv.performIntelligenceSync(ctx, owner.OrgID, key); err != nil {
			t.Fatalf("performIntelligenceSync(%s): %v", key, err)
		}
		src, err := st.IntelligenceSourceByKey(ctx, owner.OrgID, key)
		if err != nil {
			t.Fatal(err)
		}
		if src.Status != "succeeded" || src.ItemCount != 1 || len(src.RawSHA256) != 64 || src.License == "" || src.Attribution == "" {
			t.Fatalf("synced source %s = %+v", key, src)
		}
	}
	items, _, total, err := st.IntelligenceItemsFiltered(ctx, owner.OrgID, store.IntelligenceItemsFilter{Source: intel.VulnrichmentKey})
	if err != nil || total != 1 || len(items) != 1 || items[0].ExternalID != "CVE-2025-32433" || len(items[0].CWEs) != 2 {
		t.Fatalf("vulnrichment items = %+v total=%d err=%v", items, total, err)
	}
	csafItems, _, total, err := st.IntelligenceItemsFiltered(ctx, owner.OrgID, store.IntelligenceItemsFilter{Source: "csaf-acme"})
	if err != nil || total != 1 || len(csafItems) != 1 || csafItems[0].ExternalID != "CVE-2026-9001" {
		t.Fatalf("csaf items = %+v total=%d err=%v", csafItems, total, err)
	}

	// Source listing reflects fresh vs stale state after sync.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/intelligence/sources", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET sources after sync = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sourcesDoc); err != nil {
		t.Fatal(err)
	}
	byKey = map[string]store.IntelligenceSource{}
	for _, src := range sourcesDoc.Sources {
		byKey[src.Key] = src
	}
	if byKey[intel.VulnrichmentKey].Stale || byKey[intel.OSVNPMKey].Stale || byKey["csaf-acme"].Stale {
		t.Fatalf("synced sources still stale: vuln=%v npm=%v csaf=%v", byKey[intel.VulnrichmentKey].Stale, byKey[intel.OSVNPMKey].Stale, byKey["csaf-acme"].Stale)
	}
	if !byKey[intel.OSVMavenKey].Stale {
		t.Fatalf("unsynced osv-maven source is not stale: %+v", byKey[intel.OSVMavenKey])
	}

	// Autonomy freshness exposes license, attribution, redistributability and stale state.
	rec = doJSONRequest(srv, http.MethodGet, "/api/v1/system/autonomy", nil, nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /system/autonomy = %d: %s", rec.Code, rec.Body.String())
	}
	var autonomy struct {
		Freshness []struct {
			Key                 string `json:"key"`
			Stale               bool   `json:"stale"`
			Owner               string `json:"owner"`
			FreshnessSLO        string `json:"freshness_slo"`
			License             string `json:"license"`
			Attribution         string `json:"attribution"`
			RedistributionClass string `json:"redistribution_class"`
		} `json:"freshness"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &autonomy); err != nil {
		t.Fatal(err)
	}
	fresh := map[string]int{}
	for i, entry := range autonomy.Freshness {
		fresh[entry.Key] = i
		if entry.Key == "feed-cisa-vulnrichment" || entry.Key == "feed-osv-npm" || entry.Key == "feed-osv-maven" || entry.Key == "feed-csaf-acme" || entry.Key == "eol" || entry.Key == "scorecard" {
			if entry.License == "" || entry.Attribution == "" || entry.RedistributionClass == "" || entry.Owner == "" || entry.FreshnessSLO == "" {
				t.Fatalf("freshness entry %s missing registry metadata: %+v", entry.Key, entry)
			}
		}
	}
	for _, key := range []string{"feed-cisa-vulnrichment", "feed-osv-npm", "feed-osv-maven", "feed-csaf-acme", "eol", "scorecard"} {
		if _, ok := fresh[key]; !ok {
			t.Fatalf("freshness missing %s", key)
		}
	}
	if autonomy.Freshness[fresh["feed-cisa-vulnrichment"]].Stale || autonomy.Freshness[fresh["feed-csaf-acme"]].Stale {
		t.Fatal("synced new source reported stale")
	}
	if !autonomy.Freshness[fresh["feed-osv-maven"]].Stale {
		t.Fatal("unsynced osv-maven source not stale in autonomy freshness")
	}
}
