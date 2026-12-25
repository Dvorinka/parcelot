//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestCopyWorkspaceRoundTrip(t *testing.T) {
	src := t.TempDir()
	stage := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	writeTestFile(t, outsideFile, "outside", 0o600)

	writeTestFile(t, filepath.Join(src, "package.json"), `{"v":1}`, 0o600)
	writeTestFile(t, filepath.Join(src, "keep.txt"), "same", 0o400)
	writeTestFile(t, filepath.Join(src, "packages", "a", "package-lock.json"), "old-lock", 0o600)
	writeTestFile(t, filepath.Join(src, ".sandbox-work", "staged-only.txt"), "ignore", 0o600)
	if err := os.Symlink(outsideFile, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "linkdir")); err != nil {
		t.Fatal(err)
	}

	snap, err := copyWorkspaceIn(src, stage, 1<<20)
	if err != nil {
		t.Fatalf("copyWorkspaceIn: %v", err)
	}
	for _, rel := range []string{"package.json", "keep.txt", "packages/a/package-lock.json"} {
		if _, ok := snap.files[rel]; !ok {
			t.Fatalf("snapshot missing %s: %+v", rel, snap.files)
		}
	}
	for _, rel := range []string{"link.txt", "linkdir", ".sandbox-work", ".sandbox-work/staged-only.txt"} {
		if _, err := os.Lstat(filepath.Join(stage, rel)); !os.IsNotExist(err) {
			t.Fatalf("stage unexpectedly contains %s (err=%v)", rel, err)
		}
	}

	writeTestFile(t, filepath.Join(stage, ".sandbox-tmp", "scratch"), "scratch", 0o600)
	writeTestFile(t, filepath.Join(stage, ".sandbox-home", "cache"), "cache", 0o600)
	writeTestFile(t, filepath.Join(stage, "package.json"), `{"v":2}`, 0o600)
	writeTestFile(t, filepath.Join(stage, "package-lock.json"), `{"new":true}`, 0o600)
	writeTestFile(t, filepath.Join(stage, "newdir", "created.txt"), "created", 0o600)
	if err := os.Remove(filepath.Join(stage, "packages", "a", "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(stage, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	if err := copyWorkspaceOut(stage, src, snap, 1<<20); err != nil {
		t.Fatalf("copyWorkspaceOut: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(src, "package.json")); string(data) != `{"v":2}` {
		t.Fatalf("changed package.json = %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(src, "package-lock.json")); string(data) != `{"new":true}` {
		t.Fatalf("created package-lock.json = %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(src, "newdir", "created.txt")); string(data) != "created" {
		t.Fatalf("created nested file = %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(src, "packages", "a", "package-lock.json")); string(data) != "old-lock" {
		t.Fatalf("deleted stage file mutated host: %q", data)
	}
	keepInfo, err := os.Stat(filepath.Join(src, "keep.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if keepInfo.Mode().Perm() != 0o400 {
		t.Fatalf("unchanged file mode changed to %o", keepInfo.Mode().Perm())
	}
	if data, _ := os.ReadFile(outsideFile); string(data) != "outside" {
		t.Fatalf("symlink target mutated: %q", data)
	}
	for _, rel := range []string{"escape.txt", ".sandbox-home", ".sandbox-tmp"} {
		if _, err := os.Lstat(filepath.Join(src, rel)); !os.IsNotExist(err) {
			t.Fatalf("host unexpectedly contains %s (err=%v)", rel, err)
		}
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".parcelot-sandbox-copy-") {
			t.Fatalf("leftover copy-out temp file %s", entry.Name())
		}
	}
}

func TestCopyWorkspaceInBoundsAndFiltering(t *testing.T) {
	src := t.TempDir()
	stage := t.TempDir()
	writeTestFile(t, filepath.Join(src, "small.txt"), "12345678", 0o600)
	writeTestFile(t, filepath.Join(src, ".sandbox-work", "big.txt"), strings.Repeat("x", 1024), 0o600)
	writeTestFile(t, filepath.Join(src, ".sandbox-tmp", "big.txt"), strings.Repeat("x", 1024), 0o600)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	writeTestFile(t, outside, "outside", 0o600)
	if err := os.Symlink(outside, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap, err := copyWorkspaceIn(src, stage, 16)
	if err != nil {
		t.Fatalf("copyWorkspaceIn filtered workspace: %v", err)
	}
	if len(snap.files) != 1 {
		t.Fatalf("snapshot files = %+v, want only small.txt", snap.files)
	}
	if data, _ := os.ReadFile(filepath.Join(stage, "small.txt")); string(data) != "12345678" {
		t.Fatalf("small.txt = %q", data)
	}
	for _, rel := range []string{"link.txt", "pipe", ".sandbox-work", ".sandbox-tmp"} {
		if _, err := os.Lstat(filepath.Join(stage, rel)); !os.IsNotExist(err) {
			t.Fatalf("stage unexpectedly contains %s (err=%v)", rel, err)
		}
	}

	t.Run("single file over budget", func(t *testing.T) {
		over := t.TempDir()
		writeTestFile(t, filepath.Join(over, "big.txt"), "123456789", 0o600)
		if _, err := copyWorkspaceIn(over, t.TempDir(), 8); !errors.Is(err, errWorkCopyTooLarge) {
			t.Fatalf("expected errWorkCopyTooLarge, got %v", err)
		}
	})

	t.Run("total tree over budget", func(t *testing.T) {
		over := t.TempDir()
		writeTestFile(t, filepath.Join(over, "a.txt"), "123456", 0o600)
		writeTestFile(t, filepath.Join(over, "b.txt"), "123456", 0o600)
		if _, err := copyWorkspaceIn(over, t.TempDir(), 10); !errors.Is(err, errWorkCopyTooLarge) {
			t.Fatalf("expected errWorkCopyTooLarge, got %v", err)
		}
	})

	t.Run("safeJoin confinement", func(t *testing.T) {
		root := t.TempDir()
		got, err := safeJoin(root, "a/b.txt")
		if err != nil || got != filepath.Join(root, "a", "b.txt") {
			t.Fatalf("safeJoin valid = %q, %v", got, err)
		}
		for _, rel := range []string{"", ".", "..", "../escape", "a/../../escape", "/etc/passwd", "a\\b", "a/\x00b"} {
			if _, err := safeJoin(root, rel); err == nil {
				t.Errorf("safeJoin(%q) accepted unsafe path", rel)
			}
		}
	})
}

func TestCopyWorkspaceOutConfinementAndBounds(t *testing.T) {
	t.Run("parent symlink rejected without partial mutation", func(t *testing.T) {
		src := t.TempDir()
		stage := t.TempDir()
		writeTestFile(t, filepath.Join(src, "keep.txt"), "original", 0o600)
		snap, err := copyWorkspaceIn(src, stage, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(src, "escape")); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(stage, "escape", "pwn.txt"), "pwn", 0o600)
		writeTestFile(t, filepath.Join(stage, "keep.txt"), "changed", 0o600)
		if err := copyWorkspaceOut(stage, src, snap, 1<<20); err == nil {
			t.Fatal("copy-out through symlink parent succeeded")
		}
		if data, _ := os.ReadFile(filepath.Join(src, "keep.txt")); string(data) != "original" {
			t.Fatalf("workspace partially mutated: %q", data)
		}
		if _, err := os.Stat(filepath.Join(outside, "pwn.txt")); !os.IsNotExist(err) {
			t.Fatalf("outside target created (err=%v)", err)
		}
	})

	t.Run("final destination symlink rejected", func(t *testing.T) {
		src := t.TempDir()
		stage := t.TempDir()
		outside := filepath.Join(t.TempDir(), "target.txt")
		writeTestFile(t, outside, "outside", 0o600)
		if err := os.Symlink(outside, filepath.Join(src, "victim.txt")); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(src, "keep.txt"), "original", 0o600)
		snap, err := copyWorkspaceIn(src, stage, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(stage, "victim.txt"), "evil", 0o600)
		if err := copyWorkspaceOut(stage, src, snap, 1<<20); err == nil {
			t.Fatal("copy-out over symlink destination succeeded")
		}
		if data, _ := os.ReadFile(outside); string(data) != "outside" {
			t.Fatalf("symlink target mutated: %q", data)
		}
	})

	t.Run("oversize staged file rejected before mutation", func(t *testing.T) {
		src := t.TempDir()
		stage := t.TempDir()
		writeTestFile(t, filepath.Join(src, "keep.txt"), "original", 0o600)
		snap, err := copyWorkspaceIn(src, stage, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(stage, "keep.txt"), "changed", 0o600)
		writeTestFile(t, filepath.Join(stage, "big.txt"), "0123456789abcdef", 0o600)
		if err := copyWorkspaceOut(stage, src, snap, 8); !errors.Is(err, errWorkCopyTooLarge) {
			t.Fatalf("expected errWorkCopyTooLarge, got %v", err)
		}
		if data, _ := os.ReadFile(filepath.Join(src, "keep.txt")); string(data) != "original" {
			t.Fatalf("workspace partially mutated: %q", data)
		}
		if _, err := os.Stat(filepath.Join(src, "big.txt")); !os.IsNotExist(err) {
			t.Fatalf("oversize file created (err=%v)", err)
		}
	})

	t.Run("total copy-out over budget", func(t *testing.T) {
		src := t.TempDir()
		stage := t.TempDir()
		writeTestFile(t, filepath.Join(src, "a.txt"), "1234", 0o600)
		writeTestFile(t, filepath.Join(src, "b.txt"), "1234", 0o600)
		snap, err := copyWorkspaceIn(src, stage, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(stage, "a.txt"), "123456", 0o600)
		writeTestFile(t, filepath.Join(stage, "b.txt"), "123456", 0o600)
		if err := copyWorkspaceOut(stage, src, snap, 10); !errors.Is(err, errWorkCopyTooLarge) {
			t.Fatalf("expected errWorkCopyTooLarge, got %v", err)
		}
		for _, name := range []string{"a.txt", "b.txt"} {
			if data, _ := os.ReadFile(filepath.Join(src, name)); string(data) != "1234" {
				t.Fatalf("workspace partially mutated %s: %q", name, data)
			}
		}
	})

	t.Run("symlink directory in stage is not followed", func(t *testing.T) {
		src := t.TempDir()
		stage := t.TempDir()
		writeTestFile(t, filepath.Join(src, "keep.txt"), "original", 0o600)
		snap, err := copyWorkspaceIn(src, stage, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		writeTestFile(t, filepath.Join(outside, "pwn.txt"), "pwn", 0o600)
		if err := os.Symlink(outside, filepath.Join(stage, "linked")); err != nil {
			t.Fatal(err)
		}
		if err := copyWorkspaceOut(stage, src, snap, 1<<20); err != nil {
			t.Fatalf("copyWorkspaceOut: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(src, "linked")); !os.IsNotExist(err) {
			t.Fatalf("stage symlink directory copied to workspace (err=%v)", err)
		}
	})
}

func copySandboxCommand(t *testing.T) ([]string, string) {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain unavailable for sandbox probe build")
	}
	for _, path := range []string{"/usr/sbin/ip", "/usr/sbin/nft", "/etc/ssl/certs/ca-certificates.crt"} {
		if _, err := os.Stat(path); err != nil {
			t.Skipf("sandbox prerequisite %s unavailable: %v", path, err)
		}
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		if _, statErr := os.Stat("/usr/bin/bwrap"); statErr != nil {
			t.Skip("bubblewrap unavailable")
		}
	}
	podman, err := exec.LookPath("podman")
	if err != nil {
		t.Skip("podman unavailable for rootless namespace wrapper")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare unavailable for rootless namespace wrapper")
	}
	if err := exec.Command(podman, "unshare", unshare, "--net", "--mount", "/bin/true").Run(); err != nil {
		t.Skipf("rootless network/mount namespace prerequisites unavailable: %v", err)
	}

	buildDir := t.TempDir()
	sandboxPath := filepath.Join(buildDir, "parcelot-sandbox")
	build := exec.Command(goBin, "build", "-o", sandboxPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build parcelot-sandbox: %v: %s", err, out)
	}
	probeSrc := filepath.Join(buildDir, "probe.go")
	probe := `package main

import (
	"fmt"
	"os"
)

func main() {
	fail := len(os.Args) > 1 && os.Args[1] == "fail"
	data, err := os.ReadFile("/work/package.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}
	if fail {
		_ = os.WriteFile("/work/package.json", []byte("corrupted"), 0o600)
		_ = os.WriteFile("/work/partial.lock", []byte("partial"), 0o600)
		os.Exit(3)
	}
	if err := os.WriteFile("/work/package.json", append(data, []byte("-changed")...), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "write package.json:", err)
		os.Exit(1)
	}
	if err := os.WriteFile("/work/package-lock.json", []byte("{\"lock\":true}"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "write package-lock.json:", err)
		os.Exit(1)
	}
	_ = os.WriteFile("/work/.sandbox-home/leak", []byte("home"), 0o600)
	_ = os.WriteFile("/work/.sandbox-tmp/leak", []byte("tmp"), 0o600)
	fmt.Println("probe-ok")
}
`
	if err := os.WriteFile(probeSrc, []byte(probe), 0o600); err != nil {
		t.Fatal(err)
	}
	probeBin := filepath.Join(buildDir, "probe")
	build = exec.Command(goBin, "build", "-o", probeBin, probeSrc)
	build.Dir = buildDir
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build sandbox probe: %v: %s", err, out)
	}
	return []string{podman, "unshare", unshare, "--net", "--mount", sandboxPath}, probeBin
}

func TestCopyWorkModeBwrap(t *testing.T) {
	prefix, probeBin := copySandboxCommand(t)
	runSandbox := func(t *testing.T, workspace string, extra ...string) ([]byte, error) {
		t.Helper()
		args := append([]string{}, prefix...)
		args = append(args,
			"--workspace="+workspace,
			"--engine="+probeBin,
			"--proxy-port=0",
			"--max-disk-mib=32",
			"--work-mode=copy",
			"--",
		)
		args = append(args, extra...)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		return cmd.CombinedOutput()
	}

	workspace := t.TempDir()
	writeTestFile(t, filepath.Join(workspace, "package.json"), `{"v":1}`, 0o600)
	writeTestFile(t, filepath.Join(workspace, "keep.txt"), "same", 0o400)
	writeTestFile(t, filepath.Join(workspace, ".sandbox-work", "hidden.txt"), "hidden", 0o600)
	out, err := runSandbox(t, workspace, "probe")
	if err != nil {
		t.Fatalf("successful copy-mode sandbox run failed: %v: %s", err, out)
	}
	if data, _ := os.ReadFile(filepath.Join(workspace, "package.json")); string(data) != `{"v":1}-changed` {
		t.Fatalf("changed package.json = %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(workspace, "package-lock.json")); string(data) != `{"lock":true}` {
		t.Fatalf("created package-lock.json = %q", data)
	}
	if info, err := os.Stat(filepath.Join(workspace, "keep.txt")); err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("unchanged file mode/content changed: info=%v err=%v", info, err)
	}
	for _, rel := range []string{".sandbox-home", ".sandbox-tmp"} {
		if _, err := os.Lstat(filepath.Join(workspace, rel)); !os.IsNotExist(err) {
			t.Fatalf("sandbox scratch %s leaked to workspace (err=%v)", rel, err)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(workspace, ".sandbox-work", "hidden.txt")); string(data) != "hidden" {
		t.Fatalf("host .sandbox-work modified: %q", data)
	}

	failWorkspace := t.TempDir()
	writeTestFile(t, filepath.Join(failWorkspace, "package.json"), `{"v":1}`, 0o600)
	out, err = runSandbox(t, failWorkspace, "probe", "fail")
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Fatalf("failing copy-mode sandbox run error = %v output=%s", err, out)
	}
	if data, _ := os.ReadFile(filepath.Join(failWorkspace, "package.json")); string(data) != `{"v":1}` {
		t.Fatalf("failed run mutated package.json: %q", data)
	}
	if _, err := os.Lstat(filepath.Join(failWorkspace, "partial.lock")); !os.IsNotExist(err) {
		t.Fatalf("failed run copied partial.lock (err=%v)", err)
	}
}

func TestRunWorkModeValidation(t *testing.T) {
	workspace := t.TempDir()
	engine := filepath.Join(t.TempDir(), "engine")
	writeTestFile(t, engine, "#!/bin/sh\nexit 0\n", 0o700)
	base := []string{
		"--workspace=" + workspace,
		"--engine=" + engine,
		"--proxy-port=0",
		"--max-disk-mib=16",
		"--",
		"engine",
	}
	if err := run(append([]string{"--work-mode=bogus"}, base...)); err == nil || !strings.Contains(err.Error(), "work-mode") {
		t.Fatalf("invalid work mode error = %v", err)
	}
	args := append([]string{"--work-mode=copy", "--output-file=out.json", "--max-output-bytes=128"}, base...)
	if err := run(args); err == nil || !strings.Contains(err.Error(), "--output-file") {
		t.Fatalf("copy mode output-file error = %v", err)
	}
	args = []string{
		"--workspace=" + workspace,
		"--engine=" + engine,
		"--proxy-port=8080",
		"--max-disk-mib=16",
		"--work-mode=copy",
		"--",
		"engine",
	}
	if err := run(args); err == nil || !strings.Contains(err.Error(), "requires --proxy-port=0") {
		t.Fatalf("copy mode proxy error = %v", err)
	}
}
