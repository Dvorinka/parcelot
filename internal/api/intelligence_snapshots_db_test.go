//go:build dbtest

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/airgap"
	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/intel"
	"github.com/dvorinka/parcelot/internal/store"
)

func serveThroughRouter(srv *Server, cookie *http.Cookie, method, path string, body []byte, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)
	return rec
}

func TestSignedIntelligenceSnapshotsAirgapDeltaAndReportAttachmentDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-snapshot-dbtest-1234"
	user := seedAuthOrgUser(t, st, ctx, password)
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, nil, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, user.Email, password)
	recipient := seedAuthOrgUser(t, st, ctx, password)
	recipientCookie := sessionCookieFromLogin(t, srv, recipient.Email, password)

	def, _ := intel.Definition(intel.OpenSSFMaliciousKey)
	src, err := st.EnsureIntelligenceSource(ctx, store.IntelligenceSource{
		OrgID: user.OrgID, Key: def.Key, Name: def.Name, UpstreamURL: def.UpstreamURL,
		License: def.License, Attribution: def.Attribution, RedistributionClass: def.RedistributionClass,
		Transformer: def.Transformer, NormalizationVersion: def.NormalizationVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	item := func(id string) store.IntelligenceItemInput {
		return store.IntelligenceItemInput{
			ExternalID: id, Product: "evil-one", Notes: "Severity: critical. Malicious package.",
			EvidenceURL: "https://osv.dev/vulnerability/" + id,
			Raw:         json.RawMessage(`{"id":"` + id + `"}`), RawSHA256: strings.Repeat("1", 64),
			UpstreamModifiedAt: &modified,
		}
	}
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, src.ID, []store.IntelligenceItemInput{item("MAL-2026-8001")}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, src.ID, 1, strings.Repeat("a", 64), "rev-1"); err != nil {
		t.Fatal(err)
	}
	keys, err := airgap.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	export := func(since string) *httptest.ResponseRecorder {
		body := map[string]any{"private_key_pem": keys.PrivateKeyPEM}
		if since != "" {
			body["since_snapshot_id"] = since
		}
		return doJSONRequest(srv, http.MethodPost, "/api/v1/airgap/export", body, nil, cookie)
	}
	rec := export("")
	if rec.Code != http.StatusOK {
		t.Fatalf("export = %d: %s", rec.Code, rec.Body.String())
	}
	firstID := rec.Header().Get("X-Parcelot-Intel-Snapshot-Id")
	if !strings.HasPrefix(firstID, "isnap-") || rec.Header().Get("X-Parcelot-Intel-Snapshot-Type") != "full" {
		t.Fatalf("snapshot headers = %q %q", firstID, rec.Header().Get("X-Parcelot-Intel-Snapshot-Type"))
	}
	firstBundle := append([]byte(nil), rec.Body.Bytes()...)
	exportedSnap, err := st.GetIntelligenceSnapshot(ctx, user.OrgID, firstID)
	if err != nil || exportedSnap.Status != "exported" || exportedSnap.SourceCount < 1 || !strings.Contains(string(exportedSnap.Manifest), intel.OpenSSFMaliciousKey) {
		t.Fatalf("exported snapshot = %+v err=%v", exportedSnap, err)
	}

	// No source changed: a delta export must refuse with the honest sentinel.
	if rec := export(firstID); rec.Code != http.StatusNotFound || apiErrorCode(t, rec) != "no_snapshot_delta" {
		t.Fatalf("unchanged delta export = %d: %s", rec.Code, rec.Body.String())
	}

	// Change the mirror and export a delta bundle relative to the first snapshot.
	if err := st.ReplaceIntelligenceItems(ctx, user.OrgID, src.ID, []store.IntelligenceItemInput{item("MAL-2026-8001"), item("MAL-2026-8002")}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkIntelligenceSourceSucceeded(ctx, src.ID, 2, strings.Repeat("b", 64), "rev-2"); err != nil {
		t.Fatal(err)
	}
	rec = export(firstID)
	if rec.Code != http.StatusOK {
		t.Fatalf("delta export = %d: %s", rec.Code, rec.Body.String())
	}
	deltaID := rec.Header().Get("X-Parcelot-Intel-Snapshot-Id")
	if deltaID == "" || deltaID == firstID || rec.Header().Get("X-Parcelot-Intel-Snapshot-Type") != "delta" {
		t.Fatalf("delta headers = %q %q", deltaID, rec.Header().Get("X-Parcelot-Intel-Snapshot-Type"))
	}
	deltaBundle := append([]byte(nil), rec.Body.Bytes()...)

	importBundle := func(cookie *http.Cookie, bundle []byte) *httptest.ResponseRecorder {
		body, ctype := multipartBody(t, keys.PublicKeyPEM, bundle)
		return serveThroughRouter(srv, cookie, http.MethodPost, "/api/v1/airgap/import", body.Bytes(), ctype)
	}

	// A delta cannot be applied before its base snapshot exists as applied.
	rec = importBundle(recipientCookie, deltaBundle)
	if rec.Code != http.StatusConflict || apiErrorCode(t, rec) != "snapshot_base_missing" {
		t.Fatalf("delta before base = %d: %s", rec.Code, rec.Body.String())
	}
	// Import the full snapshot, then the delta.
	rec = importBundle(recipientCookie, firstBundle)
	if rec.Code != http.StatusOK {
		t.Fatalf("base import = %d: %s", rec.Code, rec.Body.String())
	}
	var importResp struct {
		IntelligenceSnapshot *store.IntelligenceSnapshotRef `json:"intelligence_snapshot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &importResp); err != nil {
		t.Fatal(err)
	}
	if importResp.IntelligenceSnapshot == nil || importResp.IntelligenceSnapshot.SnapshotID != firstID {
		t.Fatalf("import snapshot ref = %+v", importResp.IntelligenceSnapshot)
	}
	rec = importBundle(recipientCookie, deltaBundle)
	if rec.Code != http.StatusOK {
		t.Fatalf("delta import = %d: %s", rec.Code, rec.Body.String())
	}
	applied, err := st.LatestAppliedIntelligenceSnapshot(ctx, recipient.OrgID)
	if err != nil || applied.SnapshotID != deltaID || applied.Status != "applied" || applied.BaseSnapshotID != firstID || applied.AppliedAt == nil {
		t.Fatalf("latest applied snapshot = %+v err=%v", applied, err)
	}

	// Recipient reports and findings attach the applied snapshot id.
	reportRec := doJSONRequest(srv, http.MethodGet, "/api/v1/reports/portfolio", nil, nil, recipientCookie)
	if reportRec.Code != http.StatusOK {
		t.Fatalf("portfolio report = %d: %s", reportRec.Code, reportRec.Body.String())
	}
	var report struct {
		IntelligenceSnapshot *store.IntelligenceSnapshotRef `json:"intelligence_snapshot"`
	}
	if err := json.Unmarshal(reportRec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.IntelligenceSnapshot == nil || report.IntelligenceSnapshot.SnapshotID != deltaID {
		t.Fatalf("portfolio report snapshot = %+v", report.IntelligenceSnapshot)
	}
	findingsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/findings", nil, nil, recipientCookie)
	if findingsRec.Code != http.StatusOK {
		t.Fatalf("findings = %d: %s", findingsRec.Code, findingsRec.Body.String())
	}
	if !strings.Contains(findingsRec.Body.String(), `"intelligence_snapshot"`) || !strings.Contains(findingsRec.Body.String(), deltaID) {
		t.Fatalf("findings response missing snapshot id: %s", findingsRec.Body.String())
	}
	// Tampering with the bundle still fails verification after the snapshot feature.
	tampered := append([]byte(nil), firstBundle...)
	tampered[len(tampered)/2] ^= 0xff
	if rec := importBundle(recipientCookie, tampered); rec.Code != http.StatusBadRequest {
		t.Fatalf("tampered import = %d: %s", rec.Code, rec.Body.String())
	}
}
