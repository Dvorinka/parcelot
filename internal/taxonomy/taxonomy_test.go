package taxonomy

import "testing"

func TestCWEPackProvenanceAndLookup(t *testing.T) {
	if got := Count(); got != 957 {
		t.Fatalf("embedded CWE count = %d, want 957", got)
	}
	sources := Sources()
	if len(sources) != 1 {
		t.Fatalf("sources = %d, want 1", len(sources))
	}
	src := sources[0]
	if src.Source != "cwe" || src.Entries != Count() || len(src.SHA256) != 64 || src.RetrievedAt == "" || src.LicenseURL == "" {
		t.Fatalf("incomplete CWE provenance: %+v", src)
	}
	if LicenseText() == "" {
		t.Fatal("embedded CWE license text is empty")
	}
	entry, ok := Get("cwe 79")
	if !ok || entry.ID != "CWE-79" || entry.Name == "" || entry.URL == "" {
		t.Fatalf("Get(CWE-79) = %+v, %v", entry, ok)
	}
	hits := Lookup("CWE-79", 5)
	if len(hits) == 0 || hits[0].ID != "CWE-79" {
		t.Fatalf("Lookup exact CWE-79 = %+v", hits)
	}
	if _, ok := Get("CWE-999999"); ok {
		t.Fatal("unknown CWE resolved")
	}
}

func TestNormalizeCWEs(t *testing.T) {
	got := NormalizeCWEs([]string{"CWE-79: Cross-site Scripting", "cwe_89", "CWE-0079", "not-a-cwe", ""})
	want := []string{"CWE-79", "CWE-89"}
	if len(got) != len(want) {
		t.Fatalf("NormalizeCWEs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("NormalizeCWEs = %v, want %v", got, want)
		}
	}
	if got := NormalizeCWE("79"); got != "CWE-79" {
		t.Fatalf("NormalizeCWE(79) = %q", got)
	}
	if got := NormalizeCWE("CWE-0"); got != "" {
		t.Fatalf("NormalizeCWE(CWE-0) = %q, want empty", got)
	}
}
