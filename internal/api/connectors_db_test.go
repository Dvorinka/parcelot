//go:build dbtest

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/connectors"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestBYOConnectorSealedKeySyncProvenanceAndDisconnectDeleteDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	ownerPassword := "parcelot-connector-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, ownerPassword)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, srv, owner.Email, ownerPassword)

	catalog := doJSONRequest(srv, http.MethodGet, "/api/v1/connectors", nil, nil, ownerCookie)
	var body struct {
		Providers []map[string]string `json:"providers"`
	}
	if catalog.Code != 200 || json.Unmarshal(catalog.Body.Bytes(), &body) != nil || len(body.Providers) != len(connectors.Providers()) {
		t.Fatalf("catalog: %d %s", catalog.Code, catalog.Body.String())
	}
	for _, p := range body.Providers {
		for _, key := range []string{"key", "name", "description", "base_url", "path", "auth_style", "license", "attribution"} {
			if p[key] == "" {
				t.Fatalf("missing provider field %s: %+v", key, p)
			}
		}
	}
	other := seedAuthOrgUser(t, st, ctx, ownerPassword)
	otherCookie := sessionCookieFromLogin(t, srv, other.Email, ownerPassword)

	fixture, err := os.ReadFile(filepath.Join("..", "connectors", "testdata", "patchstack.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		if mode == "fail" {
			http.Error(w, "upstream error", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	}))
	defer upstream.Close()
	srv.httpClient = upstream.Client()

	const apiKey = "patchstack-secret-key-value"
	create := doJSONRequest(srv, http.MethodPost, "/api/v1/connectors", map[string]any{
		"provider": "patchstack", "name": "Patchstack", "api_key": apiKey, "base_url": upstream.URL,
	}, nil, ownerCookie)
	if create.Code != http.StatusCreated {
		t.Fatalf("create connector = %d: %s", create.Code, create.Body.String())
	}
	for _, forbidden := range []string{apiKey, "api_key_ciphertext", "api_key_nonce", "PRIVATE"} {
		if strings.Contains(create.Body.String(), forbidden) {
			t.Fatalf("create response leaked %q: %s", forbidden, create.Body.String())
		}
	}
	var created struct {
		Connector store.ConnectorConnection `json:"connector"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	conn := created.Connector
	if !conn.HasAPIKey || conn.Status != "connected" {
		t.Fatalf("created connector = %+v", conn)
	}
	// Sealed key is not stored in plaintext and decrypts back to the supplied key.
	var ciphertext, nonce []byte
	if err := st.Pool().QueryRow(ctx, `SELECT api_key_ciphertext, api_key_nonce FROM byo_connectors WHERE id=$1`, conn.ID).Scan(&ciphertext, &nonce); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ciphertext), apiKey) {
		t.Fatal("API key stored in plaintext")
	}
	decrypted, err := cipher.Decrypt(ciphertext, nonce)
	if err != nil || decrypted != apiKey {
		t.Fatalf("decrypt sealed key = %q err=%v", decrypted, err)
	}
	// Invalid creation inputs fail closed.
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/connectors", map[string]any{"provider": "patchstack", "api_key": "k"}, nil, ownerCookie); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate connector = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/connectors", map[string]any{"provider": "bogus", "api_key": "k"}, nil, ownerCookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad provider = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONRequest(srv, http.MethodPost, "/api/v1/connectors", map[string]any{"provider": "snyk", "api_key": "k", "base_url": "http://api.snyk.io"}, nil, ownerCookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("insecure base url = %d: %s", rec.Code, rec.Body.String())
	}

	// Sync stores tenant-local items with provenance, license and raw digest.
	mode = "ok"
	syncRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connectors/"+conn.ID.String()+"/sync", nil, nil, ownerCookie)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync = %d: %s", syncRec.Code, syncRec.Body.String())
	}
	if seenAuth != "Bearer "+apiKey {
		t.Fatalf("upstream auth = %q", seenAuth)
	}
	if strings.Contains(syncRec.Body.String(), apiKey) {
		t.Fatal("sync response leaked API key")
	}
	var synced struct {
		Connector           store.ConnectorConnection `json:"connector"`
		Items               int                       `json:"items"`
		License             string                    `json:"license"`
		RedistributionClass string                    `json:"redistribution_class"`
	}
	if err := json.Unmarshal(syncRec.Body.Bytes(), &synced); err != nil {
		t.Fatal(err)
	}
	if synced.Items != 1 || synced.Connector.ItemCount != 1 || synced.Connector.LastSyncAt == nil ||
		synced.RedistributionClass != connectors.RedistributionTenantLocal || synced.License == "" {
		t.Fatalf("sync result = %+v", synced)
	}
	itemsRec := doJSONRequest(srv, http.MethodGet, "/api/v1/connectors/"+conn.ID.String()+"/items", nil, nil, ownerCookie)
	if itemsRec.Code != http.StatusOK {
		t.Fatalf("items = %d: %s", itemsRec.Code, itemsRec.Body.String())
	}
	var itemsPage struct {
		Items []store.ConnectorItem `json:"items"`
	}
	if err := json.Unmarshal(itemsRec.Body.Bytes(), &itemsPage); err != nil {
		t.Fatal(err)
	}
	if len(itemsPage.Items) != 1 {
		t.Fatalf("items = %+v", itemsPage)
	}
	it := itemsPage.Items[0]
	if it.ExternalID != "PATCH-2026-0001" || it.License == "" || it.RedistributionClass != connectors.RedistributionTenantLocal ||
		it.Provenance["provider"] != "patchstack" || it.Provenance["data_scope"] != "tenant_local" ||
		len(it.Raw) == 0 || len(it.RawSHA256) != 64 {
		t.Fatalf("stored item = %+v", it)
	}

	// Failed sync keeps previous items and records error status without leaking the key.
	mode = "fail"
	failRec := doJSONRequest(srv, http.MethodPost, "/api/v1/connectors/"+conn.ID.String()+"/sync", nil, nil, ownerCookie)
	if failRec.Code != http.StatusBadGateway || strings.Contains(failRec.Body.String(), apiKey) {
		t.Fatalf("failed sync = %d: %s", failRec.Code, failRec.Body.String())
	}
	failedConn, err := st.GetConnectorConnection(ctx, owner.OrgID, conn.ID)
	if err != nil || failedConn.Status != "error" || failedConn.LastError == "" || failedConn.ItemCount != 1 {
		t.Fatalf("failed connector state = %+v err=%v", failedConn, err)
	}

	// Tenant isolation: another organization cannot read the connector or its items.
	for _, path := range []string{"/api/v1/connectors/" + conn.ID.String(), "/api/v1/connectors/" + conn.ID.String() + "/items"} {
		if rec := doJSONRequest(srv, http.MethodGet, path, nil, nil, otherCookie); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-tenant GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/connectors", nil, nil, otherCookie)
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), conn.ID.String()) {
		t.Fatalf("other tenant list = %d: %s", listRec.Code, listRec.Body.String())
	}

	// Disconnect deletes connector and tenant-local items immediately.
	delRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/connectors/"+conn.ID.String(), nil, nil, ownerCookie)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete = %d: %s", delRec.Code, delRec.Body.String())
	}
	var deleted struct {
		Status       string `json:"status"`
		DeletedItems int    `json:"deleted_items"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &deleted); err != nil {
		t.Fatal(err)
	}
	if deleted.Status != "disconnected" || deleted.DeletedItems != 1 {
		t.Fatalf("delete response = %+v", deleted)
	}
	var remaining int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*)::int FROM byo_connector_items WHERE connector_id=$1`, conn.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("connector items after disconnect = %d", remaining)
	}
	if rec := doJSONRequest(srv, http.MethodGet, "/api/v1/connectors/"+conn.ID.String(), nil, nil, ownerCookie); rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete = %d: %s", rec.Code, rec.Body.String())
	}
}
