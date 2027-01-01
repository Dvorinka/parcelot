package settings

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxEnvBackups = 3

// EnvDrift describes one difference between the managed ENV file and the
// persisted settings overrides.
type EnvDrift struct {
	Env      string `json:"env"`
	Key      string `json:"key"`
	Current  string `json:"current,omitempty"`
	Expected string `json:"expected,omitempty"`
	State    string `json:"state"` // missing | mismatch | extra
}

// EnvSyncStatus reports managed ENV reconciliation state.
type EnvSyncStatus struct {
	Path   string     `json:"path"`
	Exists bool       `json:"exists"`
	Mode   string     `json:"mode,omitempty"`
	Status string     `json:"status"` // synced | pending | error
	Drift  []EnvDrift `json:"drift,omitempty"`
	Error  string     `json:"error,omitempty"`
}

var envLinePattern = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$`)

func ownedEnvs() map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		if !e.BootstrapOnly {
			out[e.Env] = e
		}
	}
	return out
}

// overridesByEnv converts persisted key->value overrides into env->value.
func overridesByEnv(overrides map[string]string) map[string]string {
	owned := ownedEnvs()
	out := map[string]string{}
	for key, value := range overrides {
		if value == "" {
			continue
		}
		if e, ok := byKey[key]; ok && !e.BootstrapOnly {
			out[e.Env] = value
		} else if _, okEnv := owned[key]; okEnv {
			out[key] = value
		}
	}
	return out
}

func parseEnvValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		if unquoted, err := strconv.Unquote(trimmed); err == nil {
			return unquoted
		}
	}
	if len(trimmed) >= 2 && trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'' {
		return trimmed[1 : len(trimmed)-1]
	}
	if idx := strings.Index(trimmed, " #"); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	return trimmed
}

func formatEnvValue(value string) string {
	if value == "" {
		return ""
	}
	safe := true
	for _, r := range value {
		if strings.ContainsRune("._-/:@+,", r) {
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		safe = false
		break
	}
	if safe {
		return value
	}
	return strconv.Quote(value)
}

func readManagedEnv(path string) (map[string]string, []byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil, nil
		}
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("managed ENV path must not be a symlink")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if m := envLinePattern.FindStringSubmatch(line); m != nil {
			values[m[1]] = parseEnvValue(m[2])
		}
	}
	return values, raw, nil
}

// DiffManagedEnv reports drift between the managed ENV file and persisted
// overrides for all settings-owned keys.
func DiffManagedEnv(path string, overrides map[string]string) ([]EnvDrift, error) {
	values, _, err := readManagedEnv(path)
	if err != nil {
		return nil, err
	}
	want := overridesByEnv(overrides)
	owned := ownedEnvs()
	drift := []EnvDrift{}
	envs := make([]string, 0, len(owned))
	for env := range owned {
		envs = append(envs, env)
	}
	sort.Strings(envs)
	for _, env := range envs {
		entry := owned[env]
		cur, exists := values[env]
		expected, hasExpected := want[env]
		switch {
		case hasExpected && !exists:
			drift = append(drift, EnvDrift{Env: env, Key: entry.Key, Expected: expected, State: "missing"})
		case hasExpected && exists && cur != expected:
			drift = append(drift, EnvDrift{Env: env, Key: entry.Key, Current: cur, Expected: expected, State: "mismatch"})
		case !hasExpected && exists:
			drift = append(drift, EnvDrift{Env: env, Key: entry.Key, Current: cur, State: "extra"})
		}
	}
	return drift, nil
}

// ManagedEnvStatus reports env_sync state without mutating the file.
func ManagedEnvStatus(path string, overrides map[string]string) EnvSyncStatus {
	status := EnvSyncStatus{Path: path}
	if strings.TrimSpace(path) == "" {
		status.Status = "error"
		status.Error = "managed ENV file path is empty"
		return status
	}
	info, err := os.Lstat(path)
	if err == nil {
		status.Exists = true
		status.Mode = fmt.Sprintf("%04o", info.Mode().Perm())
	} else if !errors.Is(err, os.ErrNotExist) {
		status.Status = "error"
		status.Error = err.Error()
		return status
	}
	drift, err := DiffManagedEnv(path, overrides)
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return status
	}
	status.Drift = drift
	if len(drift) == 0 {
		status.Status = "synced"
	} else {
		status.Status = "pending"
	}
	return status
}

// SyncManagedEnv atomically reconciles the managed ENV file from persisted
// overrides while preserving comments, ordering and unmanaged/bootstrap keys.
// It refuses symlinks, locks the file, writes mode 0600 via temp+fsync+rename,
// and keeps at most three timestamped backups.
func SyncManagedEnv(path string, overrides map[string]string) (EnvSyncStatus, error) {
	if strings.TrimSpace(path) == "" {
		return EnvSyncStatus{Path: path, Status: "error", Error: "managed ENV file path is empty"}, errors.New("managed ENV path is empty")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		status := EnvSyncStatus{Path: path, Status: "error", Error: "managed ENV path must not be a symlink"}
		return status, errors.New(status.Error)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
		return status, err
	}
	lockPath := path + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
		return status, err
	}
	defer func() { _ = lockFile.Close() }()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
		return status, err
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	want := overridesByEnv(overrides)
	owned := ownedEnvs()
	_, raw, err := readManagedEnv(path)
	if err != nil {
		status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
		return status, err
	}
	writtenEnvs := map[string]bool{}
	lines := []string{}
	if len(raw) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	out := make([]string, 0, len(lines)+len(want))
	for _, line := range lines {
		m := envLinePattern.FindStringSubmatch(line)
		if m == nil {
			out = append(out, line)
			continue
		}
		env := m[1]
		if _, ok := owned[env]; !ok {
			out = append(out, line)
			continue
		}
		value, has := want[env]
		if !has {
			continue // unset removes the managed ENV entry
		}
		if writtenEnvs[env] {
			continue // collapse duplicates
		}
		writtenEnvs[env] = true
		if value == "" {
			out = append(out, env+"=")
		} else {
			out = append(out, env+"="+formatEnvValue(value))
		}
	}
	missing := make([]string, 0)
	for env := range want {
		if !writtenEnvs[env] {
			missing = append(missing, env)
		}
	}
	sort.Strings(missing)
	for _, env := range missing {
		value := want[env]
		if value == "" {
			out = append(out, env+"=")
		} else {
			out = append(out, env+"="+formatEnvValue(value))
		}
	}
	next := strings.Join(out, "\n")
	if next != "" {
		next += "\n"
	}
	changed := string(raw) != next
	if changed {
		// Backup existing content before replacing it.
		if len(raw) > 0 {
			backup := path + ".bak." + time.Now().UTC().Format("20060102T150405.000000000")
			if err := os.WriteFile(backup, raw, 0o600); err != nil {
				status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
				return status, err
			}
			pruneEnvBackups(path)
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".parcelot-env-*")
		if err != nil {
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
		tmpName := tmp.Name()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
		if _, err := tmp.WriteString(next); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
		if err := os.Rename(tmpName, path); err != nil {
			_ = os.Remove(tmpName)
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
		if err := os.Chmod(path, 0o600); err != nil {
			status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
			return status, err
		}
	}
	drift, err := DiffManagedEnv(path, overrides)
	if err != nil {
		status := EnvSyncStatus{Path: path, Status: "error", Error: err.Error()}
		return status, err
	}
	info, statErr := os.Lstat(path)
	status := EnvSyncStatus{Path: path, Exists: statErr == nil, Status: "synced", Drift: drift}
	if statErr == nil {
		status.Mode = fmt.Sprintf("%04o", info.Mode().Perm())
	}
	if len(drift) > 0 {
		status.Status = "pending"
	}
	return status, nil
}

func pruneEnvBackups(path string) {
	pattern := path + ".bak.*"
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) <= maxEnvBackups {
		return
	}
	sort.Strings(matches)
	for len(matches) > maxEnvBackups {
		_ = os.Remove(matches[0])
		matches = matches[1:]
	}
}
