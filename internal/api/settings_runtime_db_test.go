//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/settings"
	"github.com/dvorinka/parcelot/internal/store"
)

func mustListSettings(t *testing.T, st *store.Store, ctx context.Context) []store.InstanceSetting {
	t.Helper()
	rows, err := st.ListInstanceSettings(ctx)
	if err != nil {
		t.Fatalf("ListInstanceSettings: %v", err)
	}
	return rows
}

func TestRuntimeSettingsPrecedenceSealedSecretsManagedEnvAndResetDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "parcelot-settings-admin-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	envDir := t.TempDir()
	envPath := filepath.Join(envDir, "api.env")
	workersPath := filepath.Join(envDir, "workers.env")
	if err := os.WriteFile(envPath, []byte("# keep comment\nUNMANAGED=stay\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080", EnvFile: envPath, WorkersEnvFile: workersPath}
	srv := New(cfg, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, password)
	keys := []string{"session.ttl", "intel.ghsa.token", "db.max.conns", "auto.sync.intelligence", "otel.sample.ratio"}
	t.Cleanup(func() {
		for _, key := range keys {
			_, _ = st.DeleteInstanceSetting(ctx, key)
		}
	})
	t.Setenv("PARCELOT_SESSION_TTL", "12h")
	for _, env := range []string{"PARCELOT_DB_MAX_CONNS", "PARCELOT_INTEL_GHSA_TOKEN", "PARCELOT_AUTO_SYNC_INTELLIGENCE"} {
		t.Setenv(env, "")
	}

	// Schema lists typed entries including bootstrap-only markers.
	schemaRec := doJSONRequest(srv, http.MethodGet, "/api/v1/settings/runtime/schema", nil, nil, cookie)
	if schemaRec.Code != http.StatusOK || !strings.Contains(schemaRec.Body.String(), `"bootstrap_only":true`) || !strings.Contains(schemaRec.Body.String(), `"key":"session.ttl"`) {
		t.Fatalf("schema = %d: %s", schemaRec.Code, schemaRec.Body.String())
	}

	// Dry run validates and previews without persisting or writing ENV.
	dryRec := doJSONRequest(srv, http.MethodPut, "/api/v1/settings/runtime", map[string]any{
		"values":  map[string]string{"session.ttl": "48h", "intel.ghsa.token": "super-secret-token"},
		"dry_run": true,
	}, nil, cookie)
	if dryRec.Code != http.StatusOK {
		t.Fatalf("dry run = %d: %s", dryRec.Code, dryRec.Body.String())
	}
	if rows, err := st.ListInstanceSettings(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("dry run persisted rows: %+v err=%v", rows, err)
	}

	// Validation failures: bootstrap-only, unknown, invalid value, empty value.
	for _, body := range []map[string]any{
		{"values": map[string]string{"database.url": "postgres://evil"}},
		{"values": map[string]string{"nope.unknown": "x"}},
		{"values": map[string]string{"session.ttl": "bad"}},
		{"values": map[string]string{"session.ttl": ""}},
	} {
		rec := doJSONRequest(srv, http.MethodPut, "/api/v1/settings/runtime", body, nil, cookie)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid update %v = %d: %s", body, rec.Code, rec.Body.String())
		}
	}

	// Persist non-secret and secret overrides plus one hot-reloadable setting.
	putRec := doJSONRequest(srv, http.MethodPut, "/api/v1/settings/runtime", map[string]any{
		"values": map[string]string{
			"session.ttl":            "48h",
			"intel.ghsa.token":       "super-secret-token",
			"db.max.conns":           "32",
			"auto.sync.intelligence": "true",
		},
	}, nil, cookie)
	if putRec.Code != http.StatusOK {
		t.Fatalf("put = %d: %s", putRec.Code, putRec.Body.String())
	}
	if strings.Contains(putRec.Body.String(), "super-secret-token") {
		t.Fatalf("put response leaked secret: %s", putRec.Body.String())
	}
	var putResp struct {
		UpdatedKeys     []string `json:"updated_keys"`
		RestartRequired []string `json:"restart_required"`
		EnvSync         struct {
			Status string `json:"status"`
			Path   string `json:"path"`
		} `json:"env_sync"`
	}
	if err := json.Unmarshal(putRec.Body.Bytes(), &putResp); err != nil {
		t.Fatal(err)
	}
	if putResp.EnvSync.Status != "synced" || putResp.EnvSync.Path != envPath || len(putResp.UpdatedKeys) != 4 {
		t.Fatalf("put response = %+v", putResp)
	}
	restartSet := map[string]bool{}
	for _, k := range putResp.RestartRequired {
		restartSet[k] = true
	}
	if !restartSet["session.ttl"] || !restartSet["db.max.conns"] || restartSet["auto.sync.intelligence"] {
		t.Fatalf("restart markers = %v", putResp.RestartRequired)
	}
	if !srv.Cfg.AutoSyncIntelligence {
		t.Fatal("hot-reloadable setting was not applied")
	}

	// Secret is sealed in the database, never plaintext.
	row, err := st.GetInstanceSetting(ctx, "intel.ghsa.token")
	if err != nil || !row.IsSecret || len(row.EncryptedValue) == 0 || len(row.Nonce) == 0 || row.Value != "" || strings.Contains(string(row.EncryptedValue), "super-secret-token") {
		t.Fatalf("sealed row = %+v err=%v", row, err)
	}
	plain, err := cipher.Decrypt(row.EncryptedValue, row.Nonce)
	if err != nil || plain != "super-secret-token" {
		t.Fatalf("decrypt row = %q err=%v", plain, err)
	}
	// Simulate an API restart: persisted overrides decrypt and win over ENV
	// when configuration is resolved from scratch.
	restartOverrides := map[string]string{}
	for _, saved := range mustListSettings(t, st, ctx) {
		entry, ok := settings.Lookup(saved.Key)
		if !ok || entry.BootstrapOnly {
			continue
		}
		value := saved.Value
		if saved.IsSecret {
			value, err = cipher.Decrypt(saved.EncryptedValue, saved.Nonce)
			if err != nil {
				t.Fatal(err)
			}
		}
		restartOverrides[entry.Env] = value
	}
	restartedCfg, err := config.LoadWithOverrides(restartOverrides)
	if err != nil {
		t.Fatalf("restart config load: %v", err)
	}
	if restartedCfg.SessionTTL != 48*time.Hour || restartedCfg.IntelGHSAToken != "super-secret-token" ||
		restartedCfg.DBMaxConns != 32 || !restartedCfg.AutoSyncIntelligence {
		t.Fatalf("restarted config = ttl %s token %q conns %d auto %v",
			restartedCfg.SessionTTL, restartedCfg.IntelGHSAToken, restartedCfg.DBMaxConns, restartedCfg.AutoSyncIntelligence)
	}

	// Managed ENV preserves comments/unmanaged keys and writes both files 0600.
	for _, path := range []string{envPath, workersPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("env file %s mode/info = %v err=%v", path, info, err)
		}
	}
	raw, _ := os.ReadFile(envPath)
	text := string(raw)
	for _, want := range []string{"# keep comment", "UNMANAGED=stay", "PARCELOT_SESSION_TTL=48h", "PARCELOT_INTEL_GHSA_TOKEN=super-secret-token", "PARCELOT_DB_MAX_CONNS=32", "PARCELOT_AUTO_SYNC_INTELLIGENCE=true"} {
		if !strings.Contains(text, want) {
			t.Fatalf("managed env missing %q:\n%s", want, text)
		}
	}

	// Effective GET redacts secrets and reports precedence/source.
	getRec := doJSONRequest(srv, http.MethodGet, "/api/v1/settings/runtime", nil, nil, cookie)
	if getRec.Code != http.StatusOK || strings.Contains(getRec.Body.String(), "super-secret-token") {
		t.Fatalf("get runtime = %d: %s", getRec.Code, getRec.Body.String())
	}
	var getResp struct {
		Settings []struct {
			Key      string `json:"key"`
			Value    string `json:"value"`
			HasValue bool   `json:"has_value"`
			Source   string `json:"source"`
		} `json:"settings"`
		EnvSync struct {
			Status string `json:"status"`
		} `json:"env_sync"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatal(err)
	}
	byKey := map[string]struct {
		Value    string
		HasValue bool
		Source   string
	}{}
	for _, item := range getResp.Settings {
		byKey[item.Key] = struct {
			Value    string
			HasValue bool
			Source   string
		}{item.Value, item.HasValue, item.Source}
	}
	if byKey["session.ttl"].Value != "48h" || byKey["session.ttl"].Source != "app_override" {
		t.Fatalf("session.ttl effective = %+v", byKey["session.ttl"])
	}
	if !byKey["intel.ghsa.token"].HasValue || byKey["intel.ghsa.token"].Value != "" || byKey["intel.ghsa.token"].Source != "app_override" {
		t.Fatalf("secret effective = %+v", byKey["intel.ghsa.token"])
	}
	if byKey["job.concurrency"].Source != "default" || byKey["job.concurrency"].Value != "2" {
		t.Fatalf("default effective = %+v", byKey["job.concurrency"])
	}
	if getResp.EnvSync.Status != "synced" {
		t.Fatalf("env sync status = %+v", getResp.EnvSync)
	}

	// Single-key get.
	oneRec := doJSONRequest(srv, http.MethodGet, "/api/v1/settings/runtime/value?key=session.ttl", nil, nil, cookie)
	if oneRec.Code != http.StatusOK || !strings.Contains(oneRec.Body.String(), `"value":"48h"`) {
		t.Fatalf("single get = %d: %s", oneRec.Code, oneRec.Body.String())
	}

	// Manual ENV drift is detected and repaired by sync.
	drifted := strings.Replace(text, "PARCELOT_SESSION_TTL=48h", "PARCELOT_SESSION_TTL=99h", 1)
	if err := os.WriteFile(envPath, []byte(drifted), 0o600); err != nil {
		t.Fatal(err)
	}
	diffRec := doJSONRequest(srv, http.MethodGet, "/api/v1/settings/runtime/env-diff", nil, nil, cookie)
	if diffRec.Code != http.StatusOK || !strings.Contains(diffRec.Body.String(), `"state":"mismatch"`) || !strings.Contains(diffRec.Body.String(), `"status":"pending"`) {
		t.Fatalf("env diff = %d: %s", diffRec.Code, diffRec.Body.String())
	}
	syncRec := doJSONRequest(srv, http.MethodPost, "/api/v1/settings/runtime/sync", nil, nil, cookie)
	if syncRec.Code != http.StatusOK || !strings.Contains(syncRec.Body.String(), `"status":"synced"`) {
		t.Fatalf("sync = %d: %s", syncRec.Code, syncRec.Body.String())
	}
	raw, _ = os.ReadFile(envPath)
	if !strings.Contains(string(raw), "PARCELOT_SESSION_TTL=48h") {
		t.Fatalf("sync did not repair drift:\n%s", raw)
	}

	// Reset removes the override and managed entry; ENV (12h) takes over again.
	resetRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/settings/runtime/reset/session.ttl", nil, nil, cookie)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("reset = %d: %s", resetRec.Code, resetRec.Body.String())
	}
	resetSecret := doJSONRequest(srv, http.MethodDelete, "/api/v1/settings/runtime/reset/intel.ghsa.token", nil, nil, cookie)
	if resetSecret.Code != http.StatusOK {
		t.Fatalf("reset secret = %d: %s", resetSecret.Code, resetSecret.Body.String())
	}
	resolved := doJSONRequest(srv, http.MethodGet, "/api/v1/settings/runtime/value?key=session.ttl", nil, nil, cookie)
	if resolved.Code != http.StatusOK || !strings.Contains(resolved.Body.String(), `"source":"environment"`) || !strings.Contains(resolved.Body.String(), `"value":"12h"`) {
		t.Fatalf("reset effective = %d: %s", resolved.Code, resolved.Body.String())
	}
	raw, _ = os.ReadFile(envPath)
	if strings.Contains(string(raw), "PARCELOT_SESSION_TTL=") || strings.Contains(string(raw), "PARCELOT_INTEL_GHSA_TOKEN=") {
		t.Fatalf("reset left managed entries:\n%s", raw)
	}
	// Bootstrap-only reset is rejected.
	bootstrapRec := doJSONRequest(srv, http.MethodDelete, "/api/v1/settings/runtime/reset/database.url", nil, nil, cookie)
	if bootstrapRec.Code != http.StatusBadRequest {
		t.Fatalf("bootstrap reset = %d: %s", bootstrapRec.Code, bootstrapRec.Body.String())
	}
	_ = store.InstanceSetting{}
}
