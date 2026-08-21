package revert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// maxRevertFileSize caps how much of a file the engine will read back
// before writing over it. It matches the collector's cap: a file we
// were never willing to read whole is one we must never claim to
// restore whole.
const maxRevertFileSize = 1 << 20 // 1 MiB

// ErrNotRegularFile is returned when a path the engine is about to
// read or write is a directory, symlink, FIFO, socket, or device node.
// Every one of those is a way out of the allowlist or a way to block
// the engine forever, so none of them is ever opened.
var ErrNotRegularFile = errors.New("revert: not a regular file")

// FileInfo is the lstat-derived metadata the engine records about a
// path before it changes it, and restores afterward. It exposes only
// what the architecture permits rewind to store — mode, owner, size —
// and keeps syscall.Stat_t out of the engine and out of test fixtures.
type FileInfo struct {
	// Mode is the full mode including type bits, from lstat: a symlink
	// reports ModeSymlink, never its target's mode.
	Mode os.FileMode
	// UID and GID are numeric. Resolving them to names would make
	// renaming a user change what a revert writes back.
	UID, GID int
	Size     int64
	ModTime  time.Time
}

// Host is every effect the revert engine can have on the machine.
//
// It exists so that the dry-run path is provable rather than asserted:
// planning calls only the read methods, and a test can supply a Host
// whose every mutating method fails the test outright. It is also the
// fixture seam, so no unit test in this package touches real disk —
// the same discipline internal/collect's execFunc and readFileFunc
// enforce there.
//
// Exactly one implementation writes to disk or spawns a process, and
// it is realHost below.
type Host interface {
	// Stat lstats a path, so a symlink reports itself and is never
	// followed.
	Stat(path string) (FileInfo, error)
	// ReadFile reads a regular file whole, refusing to follow a
	// trailing symlink and refusing to block on a FIFO.
	ReadFile(path string) ([]byte, error)
	// WriteFile replaces a path's contents atomically, creating it if
	// absent, and sets its mode and owner. A reader of the path sees
	// either all of the old bytes or all of the new ones, never a
	// half-written file.
	WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error
	// Remove deletes a path. It never recurses.
	Remove(path string) error
	// Chmod and Chown change a path's permissions and owner without
	// touching its content.
	Chmod(path string, mode os.FileMode) error
	Chown(path string, uid, gid int) error
	// MkdirAll creates a directory and its parents at the given mode.
	MkdirAll(path string, mode os.FileMode) error
	// ReadDir lists a directory's entry names, sorted.
	ReadDir(path string) ([]string, error)
	// Run executes a command with an explicit argv and returns its
	// combined output. There is no shell.
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// LookPath reports where an executable would be found.
	LookPath(name string) (string, error)
}

// realHost is the production Host: the only code in this package that
// touches the filesystem or starts a process.
type realHost struct{}

// NewHost returns the Host that acts on the running machine.
func NewHost() Host { return realHost{} }

func (realHost) Stat(path string) (FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return FileInfo{}, fmt.Errorf("revert: stat %s: %w", path, err)
	}
	fi := FileInfo{Mode: info.Mode(), Size: info.Size(), ModTime: info.ModTime().UTC(), UID: -1, GID: -1}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		fi.UID, fi.GID = int(st.Uid), int(st.Gid)
	}
	return fi, nil
}

// ReadFile mirrors internal/collect's safeReadFile exactly, and for
// the same reasons: O_NOFOLLOW so a symlink planted under a watched
// directory cannot redirect the read, O_NONBLOCK so a FIFO cannot
// block the engine forever, a regular-file check, and a size cap.
func (realHost) ReadFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: every path reaching here has passed guardPath, which requires an absolute, traversal-free path inside the executor's declared domain.
	if err != nil {
		return nil, fmt.Errorf("revert: open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("revert: stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegularFile)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRevertFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("revert: read %s: %w", path, err)
	}
	if len(b) > maxRevertFileSize {
		return nil, fmt.Errorf("revert: %s is larger than %d bytes", path, maxRevertFileSize)
	}
	return b, nil
}

// WriteFile writes to a temporary file in the target's own directory,
// fsyncs it, and renames it over the target.
//
// Same-directory is not an optimisation: rename is only atomic within
// a filesystem, and staging in /tmp would silently degrade to a copy
// across a mount boundary — which is exactly the half-written
// /etc/ssh/sshd_config this engine exists to never produce. The fsync
// before the rename is what makes the guarantee survive a power loss
// rather than only a crash.
func (realHost) WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rewind-revert-*")
	if err != nil {
		return fmt.Errorf("revert: stage a replacement for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("revert: write %s: %w", path, err)
	}
	// Mode and owner are set on the staged file, before it becomes
	// visible under the real name. Setting them after the rename would
	// leave a window where the file exists at CreateTemp's 0600 and
	// whatever owner we run as, which for a file like /etc/sudoers is
	// a window where sudo is broken.
	if err := tmp.Chmod(mode.Perm()); err != nil {
		cleanup()
		return fmt.Errorf("revert: set permissions on %s: %w", path, err)
	}
	if uid >= 0 && gid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			cleanup()
			return fmt.Errorf("revert: set owner on %s: %w", path, err)
		}
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("revert: flush %s to disk: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("revert: close the replacement for %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("revert: put %s into place: %w", path, err)
	}
	return syncDir(dir)
}

// syncDir flushes a directory entry so the rename itself survives a
// power loss, not just the bytes it points at.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: dir is filepath.Dir of an already-guarded absolute path.
	if err != nil {
		return fmt.Errorf("revert: open %s: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("revert: flush %s: %w", dir, err)
	}
	return nil
}

func (realHost) Remove(path string) error {
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("revert: remove %s: %w", path, err)
	}
	return nil
}

func (realHost) Chmod(path string, mode os.FileMode) error {
	if err := os.Chmod(path, mode.Perm()); err != nil {
		return fmt.Errorf("revert: set permissions on %s: %w", path, err)
	}
	return nil
}

func (realHost) Chown(path string, uid, gid int) error {
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("revert: set owner on %s: %w", path, err)
	}
	return nil
}

func (realHost) MkdirAll(path string, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return fmt.Errorf("revert: create %s: %w", path, err)
	}
	return nil
}

func (realHost) ReadDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("revert: list %s: %w", path, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// Run executes name with an explicit argv, bound by ctx so a cancelled
// or timed-out context kills the subprocess. This is the single choke
// point every command in this package goes through, and it takes an
// argv slice: there is no shell, so there is nothing for a firewall
// rule or a filename to be interpolated into.
func (realHost) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: explicit argv, never a shell string — see .claude/rules/architecture.md
	return cmd.CombinedOutput()
}

func (realHost) LookPath(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("revert: %s is not installed on this machine: %w", name, err)
	}
	return p, nil
}
