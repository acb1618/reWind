// Package store is the only package that touches disk. It owns a bare
// git repository (the source of truth for every snapshot) and a SQLite
// index (a rebuildable accelerator over it), both under one store
// directory guarded by a single flock writer lock.
//
// Collectors return values; they never write. internal/revert is the
// only other package permitted to write to disk, and only to
// validated, targeted paths outside the store.
package store
