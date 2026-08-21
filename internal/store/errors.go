package store

import "errors"

var (
	// ErrLocked is returned when the write lock could not be acquired
	// within the caller's timeout. The caller should treat this as a
	// cheap, safe skip — never retry by breaking the lock.
	ErrLocked = errors.New("store: could not acquire write lock")

	// ErrLooserPermissions is returned by Init or Open when the store
	// directory has group or other permission bits set, or is not
	// owned by the current effective user.
	ErrLooserPermissions = errors.New("store: directory has looser permissions than required (must be 0700, owned by the current user)")

	// ErrSymlink is returned by Init or Open when the store path is a
	// symlink rather than a real directory.
	ErrSymlink = errors.New("store: path must not be a symlink")

	// ErrNewerStore is returned by Open when the on-disk store format
	// version is newer than this binary understands.
	ErrNewerStore = errors.New("store: store format is newer than this binary supports")

	// ErrNotFound is returned by Get when no snapshot with the given
	// id is indexed.
	ErrNotFound = errors.New("store: snapshot not found")

	// ErrCorrupt is returned by Get when a snapshot's git objects
	// cannot be read or fail an integrity check. It is always wrapped
	// with more specific detail.
	ErrCorrupt = errors.New("store: snapshot data is corrupt")
)
