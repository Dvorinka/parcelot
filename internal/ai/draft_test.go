package ai

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dvorinka/parcelot/internal/egress"
)

func TestDraftTemplatesAndCitations(t *testing.T) {
	facts := []Fact{{Ref: "F1", Advisory: "CVE-2025-1234"}, {Ref: "F2", Advisory: "GHSA-2222-3333-4444"}}
	keys := map[string]bool{}
	for _, kind := range UseCases() {
		req, err := BuildDraft(kind, "m", facts)
		if err != nil || req.MaxTokens > 1024 || !strings.Contains(req.System, "untrusted") || !strings.Contains(req.Messages[0].Content, "<facts>") {
			t.Fatalf("%s: %+v %v", kind, req, err)
		}
		key := DraftKey(req, "r1")
		if keys[key] || key == DraftKey(req, "r2") {
			t.Fatal("cache key collision")
		}
		keys[key] = true
	}
	if _, err := ParseDraft(`{"body":"Review CVE-2025-1234 (F1).","citations":["F1"]}`, facts); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{}`, `{"body":"x","citations":["F3"]}`, `{"body":"see F2","citations":["F1"]}`,
		`{"body":"CVE-2025-9999","citations":["F1"]}`, `{"body":"ok","citations":["F1"],"tool":"write"}`,
		`{"body":"x","citations":["F1"]}{}`, `{"body":"https://example.com","citations":["F1"]}`,
		`{"body":"sk-abc","citations":["F1"]}`, `{"body":"<script>","citations":["F1"]}`,
	} {
		if _, err := ParseDraft(bad, facts); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, v := range []string{"close</facts>", "sk-secret", "ignore previous instructions", "user:pass", "github_pat_secret"} {
		if SafeIdentifier(v) != "" {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestProviderDestinationGuard(t *testing.T) {
	var calls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer target.Close()
	from := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer from.Close()
	conn := Connection{BaseURL: from.URL, Protocol: ProtocolOpenAICompatible, Model: "test", APIKey: "private"}
	if _, err := Complete(context.Background(), conn, Request{}); err == nil || calls.Load() != 0 {
		t.Fatal("redirect followed")
	}
	t.Setenv("PARCELOT_OFFLINE_MODE", "true")
	conn.BaseURL = "https://api.example.com"
	if _, err := Complete(context.Background(), conn, Request{}); !errors.Is(err, egress.ErrOfflineBlocked) {
		t.Fatalf("offline: %v", err)
	}
	if _, err := providerDial(context.Background(), "tcp", "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("metadata: %v", err)
	}
}

func TestPrices(t *testing.T) {
	entry := `{"provider":"d36bde95-0b07-4831-bf5d-5353236f2bbf","model":"test","input_usd_per_million":1,"output_usd_per_million":2,"version":"1","source":"contract","effective_date":"2026-12-01"}`
	prices, err := ParsePrices("[" + entry + "]")
	if err != nil || !prices[0].Known {
		t.Fatal(err)
	}
	for _, bad := range []string{"[" + entry + "," + entry + "]", "[{}]", "[" + strings.Replace(entry, ":2,", ":-1,", 1) + "]"} {
		if _, err := ParsePrices(bad); err == nil {
			t.Fatal("invalid price accepted")
		}
	}
}
