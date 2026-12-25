package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	sandboxWorkDirName = ".sandbox-work"
	sandboxTmpDirName  = ".sandbox-tmp"
	sandboxHomeDirName = ".sandbox-home"
)

var errWorkCopyTooLarge = errors.New("workspace tree exceeds max disk budget")

type workspaceFileStamp struct {
	size int64
	sum  [sha256.Size]byte
}

type workspaceSnapshot struct {
	files map[string]workspaceFileStamp
}

func reservedCopyEntry(name string) bool {
	return name == sandboxWorkDirName || name == sandboxTmpDirName || name == sandboxHomeDirName
}

// safeJoin resolves a slash-separated relative path under root and rejects
// absolute paths, traversal components, and paths that escape root.
func safeJoin(root, rel string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("invalid workspace root %q", root)
	}
	if rel == "" || rel == "." || strings.ContainsAny(rel, "\\\x00") || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("unsafe relative path %q", rel)
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("unsafe relative path %q", rel)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("unsafe relative path %q", rel)
		}
	}
	joined := filepath.Join(root, filepath.FromSlash(clean))
	relBack, err := filepath.Rel(root, joined)
	if err != nil || relBack == ".." || strings.HasPrefix(relBack, ".."+string(filepath.Separator)) || filepath.IsAbs(relBack) {
		return "", fmt.Errorf("relative path %q escapes workspace root", rel)
	}
	return joined, nil
}

// copyWorkspaceIn copies regular files from the host workspace into the
// writable tmpfs stage, skipping symlinks, special files, and reserved sandbox
// directories. It fails closed when the copied tree exceeds maxBytes.
func copyWorkspaceIn(srcRoot, stageDir string, maxBytes int64) (*workspaceSnapshot, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid workspace copy budget %d", maxBytes)
	}
	snap := &workspaceSnapshot{files: map[string]workspaceFileStamp{}}
	var total int64
	err := filepath.WalkDir(srcRoot, func(srcPath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk workspace: %w", walkErr)
		}
		rel, err := filepath.Rel(srcRoot, srcPath)
		if err != nil {
			return fmt.Errorf("resolve workspace path: %w", err)
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if !strings.Contains(relSlash, "/") && reservedCopyEntry(entry.Name()) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			dst, err := safeJoin(stageDir, relSlash)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return fmt.Errorf("create staged workspace directory %s: %w", relSlash, err)
			}
			return nil
		}
		if entry.Type() != 0 {
			// Regular files only: symlinks, FIFOs, sockets, and devices are skipped.
			return nil
		}
		dst, err := safeJoin(stageDir, relSlash)
		if err != nil {
			return err
		}
		remaining := maxBytes - total
		if remaining <= 0 {
			return errWorkCopyTooLarge
		}
		stamp, err := copyRegularFileIn(srcPath, dst, remaining)
		if err != nil {
			return err
		}
		if stamp == nil {
			return nil
		}
		total += stamp.size
		if total > maxBytes {
			return errWorkCopyTooLarge
		}
		snap.files[relSlash] = *stamp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func copyRegularFileIn(srcPath, dstPath string, remaining int64) (*workspaceFileStamp, error) {
	src, err := os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open workspace file: %w", err)
	}
	defer func() { _ = src.Close() }()
	info, err := src.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat workspace file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	if info.Size() > remaining {
		return nil, errWorkCopyTooLarge
	}
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create staged workspace file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = dst.Close()
			_ = os.Remove(dstPath)
		}
	}()
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, remaining+1))
	if err != nil {
		return nil, fmt.Errorf("copy workspace file: %w", err)
	}
	if written > remaining {
		return nil, errWorkCopyTooLarge
	}
	if err := dst.Close(); err != nil {
		return nil, fmt.Errorf("close staged workspace file: %w", err)
	}
	cleanup = false
	stamp := &workspaceFileStamp{size: written}
	copy(stamp.sum[:], h.Sum(nil))
	return stamp, nil
}

type copyOutCandidate struct {
	rel      string
	srcPath  string
	destPath string
	size     int64
	sum      [sha256.Size]byte
}

// copyWorkspaceOut copies changed or created regular files from the stage back
// into the host workspace. Every candidate is confined, validated, and staged
// to a temporary file before any destination is replaced.
func copyWorkspaceOut(stageDir, workspaceRoot string, before *workspaceSnapshot, maxBytes int64) error {
	if maxBytes <= 0 {
		return fmt.Errorf("invalid workspace copy-out budget %d", maxBytes)
	}
	var candidates []copyOutCandidate
	var total int64
	err := filepath.WalkDir(stageDir, func(stagePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk staged workspace: %w", walkErr)
		}
		rel, err := filepath.Rel(stageDir, stagePath)
		if err != nil {
			return fmt.Errorf("resolve staged workspace path: %w", err)
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		top := relSlash
		if i := strings.IndexByte(relSlash, '/'); i >= 0 {
			top = relSlash[:i]
		}
		if reservedCopyEntry(top) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type() != 0 {
			// Never follow or copy stage symlinks or special files.
			return nil
		}
		src, err := os.OpenFile(stagePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("open staged file %s: %w", relSlash, err)
		}
		info, err := src.Stat()
		if err != nil {
			_ = src.Close()
			return fmt.Errorf("stat staged file %s: %w", relSlash, err)
		}
		if !info.Mode().IsRegular() {
			_ = src.Close()
			return nil
		}
		if info.Size() > maxBytes {
			_ = src.Close()
			return errWorkCopyTooLarge
		}
		h := sha256.New()
		written, copyErr := io.Copy(h, io.LimitReader(src, maxBytes+1))
		closeErr := src.Close()
		if copyErr != nil {
			return fmt.Errorf("hash staged file %s: %w", relSlash, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close staged file %s: %w", relSlash, closeErr)
		}
		if written > maxBytes {
			return errWorkCopyTooLarge
		}
		var sum [sha256.Size]byte
		copy(sum[:], h.Sum(nil))
		if before != nil {
			if stamp, ok := before.files[relSlash]; ok && stamp.size == written && stamp.sum == sum {
				return nil
			}
		}
		destPath, err := safeJoin(workspaceRoot, relSlash)
		if err != nil {
			return err
		}
		if err := validateCopyOutDestination(workspaceRoot, relSlash); err != nil {
			return err
		}
		total += written
		if total > maxBytes {
			return errWorkCopyTooLarge
		}
		candidates = append(candidates, copyOutCandidate{rel: relSlash, srcPath: stagePath, destPath: destPath, size: written, sum: sum})
		return nil
	})
	if err != nil {
		return err
	}
	return commitCopyOut(workspaceRoot, candidates)
}

func validateCopyOutDestination(workspaceRoot, rel string) error {
	parts := strings.Split(rel, "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return fmt.Errorf("invalid copy-out path %q", rel)
	}
	current := workspaceRoot
	for _, part := range parts[:len(parts)-1] {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("copy-out parent %q is not a real directory", part)
		}
	}
	dest := filepath.Join(workspaceRoot, filepath.FromSlash(rel))
	info, err := os.Lstat(dest)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("copy-out destination %q is not a regular file", rel)
	}
	return nil
}

type stagedCopyOut struct {
	tmpPath  string
	destPath string
}

func ensureSafeParents(workspaceRoot, rel string) ([]string, error) {
	parts := strings.Split(rel, "/")
	current := workspaceRoot
	var created []string
	for _, part := range parts[:len(parts)-1] {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			if err := os.Mkdir(current, 0o700); err != nil {
				return created, err
			}
			created = append(created, current)
			continue
		}
		if err != nil {
			return created, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return created, fmt.Errorf("copy-out parent %q is not a real directory", part)
		}
	}
	return created, nil
}

func commitCopyOut(workspaceRoot string, candidates []copyOutCandidate) error {
	if len(candidates) == 0 {
		return nil
	}
	var createdDirs []string
	var staged []stagedCopyOut
	cleanup := func() {
		for _, item := range staged {
			if item.tmpPath != "" {
				_ = os.Remove(item.tmpPath)
			}
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			_ = os.Remove(createdDirs[i])
		}
	}
	for _, candidate := range candidates {
		dirs, err := ensureSafeParents(workspaceRoot, candidate.rel)
		createdDirs = append(createdDirs, dirs...)
		if err != nil {
			cleanup()
			return fmt.Errorf("prepare copy-out directory for %s: %w", candidate.rel, err)
		}
		if info, err := os.Lstat(candidate.destPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				cleanup()
				return fmt.Errorf("copy-out destination %q is not a regular file", candidate.rel)
			}
		} else if !os.IsNotExist(err) {
			cleanup()
			return fmt.Errorf("stat copy-out destination %s: %w", candidate.rel, err)
		}
		src, err := os.OpenFile(candidate.srcPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			cleanup()
			return fmt.Errorf("open staged file %s: %w", candidate.rel, err)
		}
		info, err := src.Stat()
		if err != nil {
			_ = src.Close()
			cleanup()
			return fmt.Errorf("stat staged file %s: %w", candidate.rel, err)
		}
		if !info.Mode().IsRegular() {
			_ = src.Close()
			cleanup()
			return fmt.Errorf("staged file %s is not a regular file", candidate.rel)
		}
		tmp, err := os.CreateTemp(filepath.Dir(candidate.destPath), ".parcelot-sandbox-copy-*")
		if err != nil {
			_ = src.Close()
			cleanup()
			return fmt.Errorf("create copy-out staging file for %s: %w", candidate.rel, err)
		}
		tmpPath := tmp.Name()
		staged = append(staged, stagedCopyOut{tmpPath: tmpPath, destPath: candidate.destPath})
		h := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(src, candidate.size+1))
		closeTmpErr := tmp.Close()
		closeSrcErr := src.Close()
		if copyErr != nil {
			cleanup()
			return fmt.Errorf("copy staged file %s: %w", candidate.rel, copyErr)
		}
		if closeTmpErr != nil {
			cleanup()
			return fmt.Errorf("close copy-out staging file for %s: %w", candidate.rel, closeTmpErr)
		}
		if closeSrcErr != nil {
			cleanup()
			return fmt.Errorf("close staged file %s: %w", candidate.rel, closeSrcErr)
		}
		var sum [sha256.Size]byte
		copy(sum[:], h.Sum(nil))
		if written != candidate.size || sum != candidate.sum {
			cleanup()
			return fmt.Errorf("staged file %s changed during copy-out", candidate.rel)
		}
		if err := os.Chmod(tmpPath, 0o600); err != nil {
			cleanup()
			return fmt.Errorf("chmod copy-out staging file for %s: %w", candidate.rel, err)
		}
	}
	for i := range staged {
		if err := os.Rename(staged[i].tmpPath, staged[i].destPath); err != nil {
			cleanup()
			return fmt.Errorf("commit workspace file %s: %w", staged[i].destPath, err)
		}
		staged[i].tmpPath = ""
	}
	return nil
}
