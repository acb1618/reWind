package collect

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

// maxCollectFileSize caps how much of a single file a collector will
// read. A file over this size is reported as ErrFileTooLarge by
// safeReadFile rather than read; callers treat that as "metadata
// only" per the architecture's oversized-file rule.
const maxCollectFileSize = 1 << 20 // 1 MiB

// ErrFileTooLarge is returned by safeReadFile when the target exceeds
// maxCollectFileSize. It is not a collection failure: callers record
// the file as metadata only and carry on, the same treatment a secret
// gets.
var ErrFileTooLarge = errors.New("collect: file exceeds the read size cap")

// ErrNotRegularFile is returned by safeReadFile when the target is a
// directory, symlink, FIFO, socket, or device node rather than a
// regular file. Callers record what it is and never read it.
var ErrNotRegularFile = errors.New("collect: not a regular file")

// readFileFunc abstracts reading a file's full content so tests can
// supply fixtures without touching real disk; production collectors
// use safeReadFile.
type readFileFunc func(path string) ([]byte, error)

// readDirFunc abstracts listing a directory's entries, sorted by
// name; production collectors use os.ReadDir via realReadDir.
type readDirFunc func(path string) ([]os.DirEntry, error)

// fileMeta is the lstat-derived metadata a collector records about a
// path. It deliberately exposes only what the architecture permits us
// to store — mode, owner, size, mtime, and a symlink's target — and
// keeps syscall.Stat_t out of both collectors and test fixtures.
type fileMeta struct {
	// Mode is the full mode including type bits, from lstat: a
	// symlink reports ModeSymlink, never the target's mode.
	Mode os.FileMode
	// UID and GID are numeric on purpose. Resolving them to names
	// would make renaming a user change every file item on the box.
	UID, GID uint32
	Size     int64
	ModTime  time.Time
	// LinkTarget is set only when Mode&os.ModeSymlink != 0. The link
	// is recorded, never followed.
	LinkTarget string
}

// statFunc abstracts lstat-ing a path so tests can supply fixtures
// without touching real disk. It never follows a trailing symlink.
type statFunc func(path string) (fileMeta, error)

// safeReadFile opens path refusing to follow a trailing symlink and
// refusing to block on a FIFO or device node, verifies it is a
// regular file, and reads it whole, refusing files over
// maxCollectFileSize. This is the one file-open path every collector
// in this package uses to read file content, per the security
// invariant that all collector file reads are O_NOFOLLOW, O_NONBLOCK,
// regular-file-checked, and size-capped.
//
// O_NONBLOCK is what makes the regular-file check reachable: opening
// a FIFO O_RDONLY without it blocks forever waiting for a writer,
// which is exactly the "block a collector forever" attack in the
// ADR's threat A5.
func safeReadFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: callers pass paths validated against the collector's allowlist matcher.
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegularFile)
	}
	if info.Size() > maxCollectFileSize {
		return nil, fmt.Errorf("%s: %d bytes: %w", path, info.Size(), ErrFileTooLarge)
	}

	// Read one byte past the cap so a file that grew between the
	// stat above and this read is reported rather than silently
	// truncated — a truncated read would still produce an
	// authoritative-looking digest, over the wrong bytes.
	b, err := io.ReadAll(io.LimitReader(f, maxCollectFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(b) > maxCollectFileSize {
		return nil, fmt.Errorf("%s: grew past %d bytes while reading: %w", path, maxCollectFileSize, ErrFileTooLarge)
	}
	return b, nil
}

// realReadDir lists a directory's entries via os.ReadDir, which
// already returns them sorted by filename.
func realReadDir(path string) ([]os.DirEntry, error) {
	return os.ReadDir(path)
}

// realLstat implements statFunc against the real filesystem. It uses
// os.Lstat, so a symlink reports itself rather than its target, and
// reads the link target for symlinks without ever opening it.
func realLstat(path string) (fileMeta, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileMeta{}, fmt.Errorf("lstat %s: %w", path, err)
	}

	m := fileMeta{
		Mode:    info.Mode(),
		Size:    info.Size(),
		ModTime: info.ModTime().UTC(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		m.UID = st.Uid
		m.GID = st.Gid
	}
	if m.Mode&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return m, fmt.Errorf("readlink %s: %w", path, err)
		}
		m.LinkTarget = target
	}
	return m, nil
}
