package settings

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRegistryCoversEveryConfigEnvExactlyOnce(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "config", "config.go"))
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`"(PARCELOT_[A-Z0-9_]+|OTEL_[A-Z0-9_]+|SENTRY_DSN)"`)
	seen := map[string]bool{}
	for _, m := range pattern.FindAllStringSubmatch(string(raw), -1) {
		seen[m[1]] = true
	}
	if len(seen) == 0 {
		t.Fatal("no config env names found")
	}
	envCounts := map[string]int{}
	keyCounts := map[string]int{}
	for _, e := range Entries() {
		envCounts[e.Env]++
		keyCounts[e.Key]++
		if envCounts[e.Env] > 1 {
			t.Fatalf("env %s mapped more than once", e.Env)
		}
		if keyCounts[e.Key] > 1 {
			t.Fatalf("key %s mapped more than once", e.Key)
		}
		if e.BootstrapOnly != BootstrapEnvs[e.Env] {
			t.Fatalf("bootstrap flag mismatch for %s", e.Env)
		}
	}
	for env := range seen {
		if envCounts[env] != 1 {
			t.Errorf("config env %s mapped %d times in settings registry", env, envCounts[env])
		}
	}
	for _, env := range BootstrapKeys() {
		if !BootstrapEnvs[env] {
			t.Errorf("bootstrap key %s missing from BootstrapEnvs", env)
		}
		if _, ok := LookupEnv(env); !ok {
			t.Errorf("bootstrap env %s missing from registry", env)
		}
	}
	for env := range envCounts {
		if !seen[env] {
			t.Errorf("settings registry env %s is not referenced by config.go", env)
		}
	}
	// Bootstrap settings are read-only and rejected for write validation paths.
	for _, env := range BootstrapKeys() {
		e, _ := LookupEnv(env)
		if !e.BootstrapOnly || e.HotReloadable {
			t.Fatalf("bootstrap entry %s writable/hot: %+v", env, e)
		}
	}
}

func TestResolvePrecedenceAndSecretRedaction(t *testing.T) {
	env := map[string]string{
		"PARCELOT_SESSION_TTL":      "12h",
		"PARCELOT_INTEL_GHSA_TOKEN": "env-token",
		"PARCELOT_DB_MAX_CONNS":     "24",
	}
	overrides := map[string]string{
		"session.ttl":      "48h",
		"intel.ghsa.token": "override-token",
	}
	resolved := Resolve(env, overrides)
	byKey := map[string]EffectiveEntry{}
	for _, item := range resolved {
		byKey[item.Key] = item
	}
	if got := byKey["session.ttl"]; got.Value != "48h" || got.Source != SourceAppOverride || !got.RestartRequired {
		t.Fatalf("override precedence = %+v", got)
	}
	if got := byKey["db.max.conns"]; got.Value != "24" || got.Source != SourceEnvironment {
		t.Fatalf("env precedence = %+v", got)
	}
	if got := byKey["job.concurrency"]; got.Source != SourceDefault || got.Value != "2" {
		t.Fatalf("default precedence = %+v", got)
	}
	secret := byKey["intel.ghsa.token"]
	if !secret.Secret || !secret.HasValue || secret.Value != "" || secret.Source != SourceAppOverride {
		t.Fatalf("secret redaction = %+v", secret)
	}
	if strings.Contains(strings.Join([]string{secret.Value, secret.Default}, ""), "token") {
		t.Fatalf("secret leaked in resolved entry: %+v", secret)
	}
	// Bootstrap-only values are shown read-only and never take overrides.
	eff := EffectiveValue(Entry{Env: "PARCELOT_DATABASE_URL", Default: "x", BootstrapOnly: true}, env, map[string]string{"database.url": "evil"})
	if eff != "x" {
		t.Fatalf("bootstrap effective = %q", eff)
	}
}

func TestValidateTypes(t *testing.T) {
	good := map[string]string{
		"session.ttl": "5m", "offline.mode": "true", "db.max.conns": "8",
		"otel.sample.ratio": "0.5", "allowed.origins": "http://a,http://b",
		"ai.prices": `[]`, "public.url": "https://parcelot.example",
	}
	for key, value := range good {
		e, ok := Lookup(key)
		if !ok {
			t.Fatalf("missing key %s", key)
		}
		if err := Validate(e, value); err != nil {
			t.Errorf("Validate(%s=%q): %v", key, value, err)
		}
	}
	bad := map[string]string{
		"session.ttl": "not-a-duration", "offline.mode": "maybe", "db.max.conns": "abc",
		"otel.sample.ratio": "nan?", "ai.prices": "{", "public.url": "http://remote.example",
	}
	for key, value := range bad {
		e, _ := Lookup(key)
		if err := Validate(e, value); err == nil {
			t.Errorf("Validate(%s=%q) accepted", key, value)
		}
	}
}

func TestManagedEnvWritebackDriftCommentsModeBackupAndSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api.env")
	initial := "# keep this comment\nPARCELOT_DATABASE_URL=postgres://bootstrap\n# another\nUNMANAGED_KEY=keep-me\nPARCELOT_SESSION_TTL=12h\n"
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	overrides := map[string]string{
		"session.ttl":      "48h",
		"intel.ghsa.token": "secret-token",
		"db.max.conns":     "24",
	}
	drift, err := DiffManagedEnv(path, overrides)
	if err != nil || len(drift) == 0 {
		t.Fatalf("initial drift = %+v err=%v", drift, err)
	}
	status, err := SyncManagedEnv(path, overrides)
	if err != nil {
		t.Fatalf("SyncManagedEnv: %v", err)
	}
	if status.Status != "synced" || status.Mode != "0600" || !status.Exists {
		t.Fatalf("sync status = %+v", status)
	}
	raw, _ := os.ReadFile(path)
	text := string(raw)
	for _, want := range []string{"# keep this comment", "# another", "UNMANAGED_KEY=keep-me", "PARCELOT_DATABASE_URL=postgres://bootstrap", "PARCELOT_SESSION_TTL=48h", "PARCELOT_INTEL_GHSA_TOKEN=secret-token", "PARCELOT_DB_MAX_CONNS=24"} {
		if !strings.Contains(text, want) {
			t.Fatalf("managed env missing %q:\n%s", want, text)
		}
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	// Idempotent second sync does not create more backups or alter content.
	before, _ := filepath.Glob(path + ".bak.*")
	status, err = SyncManagedEnv(path, overrides)
	if err != nil || status.Status != "synced" {
		t.Fatalf("second sync = %+v err=%v", status, err)
	}
	after, _ := filepath.Glob(path + ".bak.*")
	if len(after) != len(before) || len(after) != 1 {
		t.Fatalf("backup count changed: before=%v after=%v", before, after)
	}
	// Manual ENV edit under a persisted override is detected as drift.
	edited := strings.Replace(text, "PARCELOT_SESSION_TTL=48h", "PARCELOT_SESSION_TTL=99h", 1)
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	status = ManagedEnvStatus(path, overrides)
	if status.Status != "pending" || len(status.Drift) != 1 || status.Drift[0].State != "mismatch" {
		t.Fatalf("drift status = %+v", status)
	}
	if _, err := SyncManagedEnv(path, overrides); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	if !strings.Contains(string(raw), "PARCELOT_SESSION_TTL=48h") {
		t.Fatal("sync did not repair drifted ENV")
	}
	// Unset removes managed entry and falls back to ENV/default.
	delete(overrides, "session.ttl")
	status, err = SyncManagedEnv(path, overrides)
	if err != nil || status.Status != "synced" {
		t.Fatalf("unset sync = %+v err=%v", status, err)
	}
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), "PARCELOT_SESSION_TTL=") {
		t.Fatalf("unset left managed entry:\n%s", raw)
	}
	// Backup retention is bounded to three backups.
	for i := 0; i < 5; i++ {
		overrides["db.max.conns"] = string(rune('3' + i))
		if _, err := SyncManagedEnv(path, overrides); err != nil {
			t.Fatal(err)
		}
	}
	backups, _ := filepath.Glob(path + ".bak.*")
	if len(backups) > maxEnvBackups {
		t.Fatalf("backup retention exceeded: %v", backups)
	}
	// Symlink target is refused.
	link := filepath.Join(dir, "link.env")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncManagedEnv(link, overrides); err == nil {
		t.Fatal("symlink target accepted")
	}
}

func TestRuntimeDatabaseURLIsWriteOnly(t *testing.T) {
	for _, item := range Resolve(map[string]string{"PARCELOT_DATABASE_URL": "postgres://user:fixture@localhost/db"}, nil) {
		if item.Key == "database.url" {
			if !item.Secret || !item.HasValue || item.Value != "" || item.Default != "" {
				t.Fatal("database connection URL must be redacted")
			}
			return
		}
	}
	t.Fatal("missing database.url")
}
