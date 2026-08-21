package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInit_CreatesLayout(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = s.Close() }()

	for _, want := range []string{"store", "tmp", "lock", "index.db", "VERSION"} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("expected %s to exist: %v", want, err)
		}
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat store dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("store dir mode = %#o, want 0700", perm)
	}
}

func TestInit_ThenOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s1, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s2.Close() }()
}

func TestOpen_RefusesLooserPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	_, err = Open(dir)
	if !errors.Is(err, ErrLooserPermissions) {
		t.Fatalf("Open() error = %v, want ErrLooserPermissions", err)
	}
}

func TestOpen_RefusesSymlink(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	s, err := Init(realDir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	linkPath := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	_, err = Open(linkPath)
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("Open() error = %v, want ErrSymlink", err)
	}
}

func TestOpen_RefusesNewerStoreVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("999\n"), 0o600); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}

	_, err = Open(dir)
	if !errors.Is(err, ErrNewerStore) {
		t.Fatalf("Open() error = %v, want ErrNewerStore", err)
	}
}

func TestOpen_RefusesNonDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	_, err := Open(path)
	if err == nil {
		t.Fatalf("expected an error opening a non-directory path")
	}
}

func TestInit_MkdirAllFailure(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "readonly")
	if err := os.MkdirAll(parent, 0o500); err != nil {
		t.Fatalf("create readonly parent: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

	dir := filepath.Join(parent, "rewind")
	_, err := Init(dir)
	if err == nil {
		t.Fatalf("expected Init to fail under a read-only parent directory")
	}
}

func TestOpen_MissingVersionFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := os.Remove(filepath.Join(dir, "VERSION")); err != nil {
		t.Fatalf("remove VERSION: %v", err)
	}

	if _, err := Open(dir); err == nil {
		t.Fatalf("expected an error opening a store with no VERSION file")
	}
}

func TestOpen_MalformedVersionFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("not-a-number\n"), 0o600); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}

	if _, err := Open(dir); err == nil {
		t.Fatalf("expected an error opening a store with a malformed VERSION file")
	}
}

func TestOpen_RecreatesMissingTmpDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := os.RemoveAll(filepath.Join(dir, "tmp")); err != nil {
		t.Fatalf("remove tmp dir: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s2.Close() }()

	if _, err := os.Stat(filepath.Join(dir, "tmp")); err != nil {
		t.Errorf("expected tmp dir to be recreated: %v", err)
	}
}

func TestOpen_UpgradesOlderStoreVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("0\n"), 0o600); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s2.Close() }()

	got, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	if string(got) != "1\n" {
		t.Errorf("VERSION after opening an older store = %q, want %q", got, "1\n")
	}
}

func TestInit_RefusesInvalidPath(t *testing.T) {
	// An embedded NUL byte makes the underlying Lstat syscall fail
	// with something other than "not exist", exercising Init's
	// generic-stat-error branch rather than the fresh-create path.
	_, err := Init(filepath.Join(t.TempDir(), "bad\x00path"))
	if err == nil {
		t.Fatalf("expected an error for a path with an embedded NUL byte")
	}
}

func TestOpen_UnreadableTmpDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	tmpDir := filepath.Join(dir, "tmp")
	if err := os.Chmod(tmpDir, 0o000); err != nil {
		t.Fatalf("chmod tmp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(tmpDir, 0o700) })

	if _, err := Open(dir); err == nil {
		t.Fatalf("expected an error opening a store whose tmp dir is unreadable")
	}
}

func TestClose_NilDBIsANoop(t *testing.T) {
	s := &Store{}
	if err := s.Close(); err != nil {
		t.Errorf("Close() on a zero-value Store = %v, want nil", err)
	}
}

func TestInit_ClearsStaleTmpContents(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	stale := filepath.Join(dir, "tmp", "leftover.tmp")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatalf("write stale tmp file: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s2.Close() }()

	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected stale tmp file to be cleared, stat err = %v", err)
	}
}
