package store

import (
	"database/sql"
	"path/filepath"
	"time"

	"github.com/go-git/go-git/v5"
)

// StoreFormatVersion is the on-disk store layout / SQLite schema
// version. It moves independently of model.SchemaVersion, which
// versions the canonical encoding and domain model shape instead.
const StoreFormatVersion = 1

// DefaultPath is where rewind's store lives absent an operator
// override. It is root-owned and 0700; see Init.
const DefaultPath = "/var/lib/rewind"

// Store is a handle to an open rewind store: a bare git repository (the
// source of truth) plus a SQLite index (a rebuildable accelerator),
// both under one directory guarded by a single flock writer lock.
type Store struct {
	path     string
	repo     *git.Repository
	db       *sql.DB
	lockPath string

	// nowFunc is overridden in tests for deterministic Prune behavior.
	// It defaults to time.Now.
	nowFunc func() time.Time
}

func (s *Store) storeDir() string { return filepath.Join(s.path, "store") }

func (s *Store) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

// Close releases the store's SQLite handle. It does not release any
// write lock — locks are acquired and released per-operation, never
// held across the lifetime of a Store.
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}
