package collect

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

// argKey joins a command and its arguments into the lookup key used by
// fixtureExec, so a call site and its stub registration always agree
// on the key even when an argument (like dpkgQueryFormat) contains
// tabs or newlines.
func argKey(name string, args ...string) string {
	return strings.Join(append([]string{name}, args...), "\x00")
}

// fixtureExec returns an execFunc that never shells out: it looks up
// the call by argKey(name, args...) in byArgs and fails the test on
// any call it doesn't recognize.
func fixtureExec(t *testing.T, byArgs map[string][]byte) execFunc {
	t.Helper()
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, ok := byArgs[argKey(name, args...)]
		if !ok {
			t.Fatalf("unexpected exec call: %s %v", name, args)
		}
		return out, nil
	}
}

// readFixture reads a committed testdata file, failing the test if it
// can't.
func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return b
}

// fixtureReadFile returns a readFileFunc that never touches real
// disk: a path present in byPath returns its bytes, and any other
// path returns a fs.ErrNotExist-wrapped error, mirroring the
// overwhelmingly common "this file doesn't exist on this box" case
// that collectors treat as "nothing here" rather than a failure.
func fixtureReadFile(byPath map[string][]byte) readFileFunc {
	return func(path string) ([]byte, error) {
		if b, ok := byPath[path]; ok {
			return b, nil
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
}

// fixtureDirEntry is a minimal os.DirEntry for tests, so directory
// listings can be stubbed without touching real disk. mode carries
// the full mode including type bits so a fixture can present a
// symlink, FIFO, or device node — the cases a configs collector has
// to refuse to open.
type fixtureDirEntry struct {
	name  string
	isDir bool
	mode  fs.FileMode
}

func (e fixtureDirEntry) Name() string { return e.name }
func (e fixtureDirEntry) IsDir() bool  { return e.isDir }
func (e fixtureDirEntry) Type() fs.FileMode {
	if e.isDir {
		return e.mode | fs.ModeDir
	}
	return e.mode.Type()
}
func (e fixtureDirEntry) Info() (fs.FileInfo, error) {
	return fixtureFileInfo{name: e.name, mode: e.mode, isDir: e.isDir}, nil
}

type fixtureFileInfo struct {
	name  string
	mode  fs.FileMode
	isDir bool
}

func (fi fixtureFileInfo) Name() string       { return fi.name }
func (fi fixtureFileInfo) Size() int64        { return 0 }
func (fi fixtureFileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi fixtureFileInfo) ModTime() time.Time { return time.Time{} }
func (fi fixtureFileInfo) IsDir() bool        { return fi.isDir }
func (fi fixtureFileInfo) Sys() any           { return nil }

// fixtureStat returns a statFunc that never touches real disk: a path
// present in byPath returns its stubbed metadata, and any other path
// returns a fs.ErrNotExist-wrapped error.
func fixtureStat(byPath map[string]fileMeta) statFunc {
	return func(path string) (fileMeta, error) {
		if m, ok := byPath[path]; ok {
			return m, nil
		}
		return fileMeta{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
}

// fixtureReadDir returns a readDirFunc that never touches real disk:
// a directory present in byDir returns its stubbed entries, and any
// other directory returns a fs.ErrNotExist-wrapped error.
func fixtureReadDir(byDir map[string][]os.DirEntry) readDirFunc {
	return func(path string) ([]os.DirEntry, error) {
		if entries, ok := byDir[path]; ok {
			return entries, nil
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
}
