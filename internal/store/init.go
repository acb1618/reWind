package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/go-git/go-git/v5"
)

// Init creates a fresh store at path if nothing exists there yet — the
// /var/lib/rewind-shaped directory layout, a bare git repository, the
// SQLite index with its schema applied, and a VERSION marker — then
// returns an open handle to it. If path already exists, Init validates
// it exactly as Open does and reopens it; it does not overwrite
// existing store contents.
func Init(path string) (*Store, error) {
	info, statErr := os.Lstat(path)
	switch {
	case errors.Is(statErr, fs.ErrNotExist):
		if err := createStoreLayout(path); err != nil {
			return nil, err
		}
	case statErr != nil:
		return nil, fmt.Errorf("store: stat %s: %w", path, statErr)
	default:
		if err := checkStorePermissions(path, info); err != nil {
			return nil, err
		}
	}
	return openStore(path)
}

// Open attaches to an existing store at path. It enforces the same
// permission, symlink, and store-format checks as Init — this is the
// point at which "refuse to start if looser" is actually load-bearing,
// at every process startup, not deferred to a future doctor command.
func Open(path string) (*Store, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("store: stat %s: %w", path, err)
	}
	if err := checkStorePermissions(path, info); err != nil {
		return nil, err
	}
	return openStore(path)
}

// checkStorePermissions refuses a store path that is a symlink, is not
// a directory, has group/other permission bits set, or is not owned by
// the current effective user.
func checkStorePermissions(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("store: %s is not a directory", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %#o", ErrLooserPermissions, path, info.Mode().Perm())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("store: cannot determine the owner of %s", path)
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %s is not owned by the current user", ErrLooserPermissions, path)
	}
	return nil
}

func createStoreLayout(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("store: create %s: %w", path, err)
	}
	// MkdirAll's mode is subject to umask; force it explicitly. 0700 on
	// a directory is the ADR's required store permission, not a gosec
	// G302 violation — that rule is tuned for file permissions.
	if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // directory mode, must be 0700 per the store's security invariant
		return fmt.Errorf("store: chmod %s: %w", path, err)
	}

	if _, err := git.PlainInit(filepath.Join(path, "store"), true); err != nil {
		return fmt.Errorf("store: init bare git repo: %w", err)
	}

	if err := os.MkdirAll(filepath.Join(path, "tmp"), 0o700); err != nil {
		return fmt.Errorf("store: create tmp dir: %w", err)
	}

	lf, err := os.OpenFile(filepath.Join(path, "lock"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("store: create lock file: %w", err)
	}
	if err := lf.Close(); err != nil {
		return fmt.Errorf("store: create lock file: %w", err)
	}

	versionContent := fmt.Sprintf("%d\n", StoreFormatVersion)
	if err := os.WriteFile(filepath.Join(path, "VERSION"), []byte(versionContent), 0o600); err != nil {
		return fmt.Errorf("store: write VERSION: %w", err)
	}

	return nil
}

// openStore does the work shared by Init and Open once the store
// directory itself has been validated: clear stale tmp staging, check
// the store format version, open the git repo and SQLite index, and
// run migrations.
func openStore(path string) (*Store, error) {
	if err := clearDir(filepath.Join(path, "tmp")); err != nil {
		return nil, err
	}

	version, err := readStoreVersion(path)
	if err != nil {
		return nil, err
	}
	if version > StoreFormatVersion {
		return nil, fmt.Errorf("%w: store is version %d, this binary supports up to %d",
			ErrNewerStore, version, StoreFormatVersion)
	}

	repo, err := git.PlainOpen(filepath.Join(path, "store"))
	if err != nil {
		return nil, fmt.Errorf("store: open git repo: %w", err)
	}

	dbPath := filepath.Join(path, "index.db")
	db, err := openDB(dbPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: chmod index.db: %w", err)
	}

	if err := runMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	if version < StoreFormatVersion {
		versionContent := fmt.Sprintf("%d\n", StoreFormatVersion)
		if err := os.WriteFile(filepath.Join(path, "VERSION"), []byte(versionContent), 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: update VERSION: %w", err)
		}
	}

	return &Store{
		path:     path,
		repo:     repo,
		db:       db,
		lockPath: filepath.Join(path, "lock"),
	}, nil
}

func readStoreVersion(path string) (int, error) {
	b, err := os.ReadFile(filepath.Join(path, "VERSION"))
	if err != nil {
		return 0, fmt.Errorf("store: read VERSION: %w", err)
	}
	version, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, fmt.Errorf("store: parse VERSION: %w", err)
	}
	return version, nil
}

// clearDir removes the contents of dir without removing dir itself,
// creating it first if it does not yet exist.
func clearDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return os.MkdirAll(dir, 0o700)
		}
		return fmt.Errorf("store: read %s: %w", dir, err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("store: clear %s: %w", dir, err)
		}
	}
	return nil
}
