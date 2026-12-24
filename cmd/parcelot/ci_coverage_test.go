package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCIScanFailsOnCorruptLockfileUnlessAllowed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte("GEM\n  specs:\n    rack (broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runCIScan([]string{"--offline", "--quiet", "--fail-on", "high", dir})
	var ee *exitError
	if !errors.As(err, &ee) || ee.code == 0 {
		t.Fatalf("runCIScan error = %v, want non-zero exitError", err)
	}
	if !strings.Contains(ee.msg, "Gemfile.lock") {
		t.Fatalf("exit message = %q, want Gemfile.lock named", ee.msg)
	}
	if err := os.WriteFile(filepath.Join(dir, ".parcelot.yml"), []byte("allow_incomplete: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCIScan([]string{"--offline", "--quiet", dir}); err != nil {
		t.Fatalf("runCIScan with allow_incomplete = %v, want nil", err)
	}
}
