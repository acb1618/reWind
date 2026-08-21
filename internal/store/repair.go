package store

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// CorruptionReport is the result of a full-store integrity scan: how
// many snapshots exist, and which of them (if any) failed to read
// back. Verify only observes — it never repairs anything.
type CorruptionReport struct {
	SnapshotCount int
	Corrupt       []CorruptSnapshot
}

// CorruptSnapshot names one snapshot that failed to read back cleanly,
// and the error Get returned for it.
type CorruptSnapshot struct {
	ID  model.SnapshotID
	Err string
}

// Verify walks every indexed snapshot and attempts a full Get on each
// — the same read a diff or a revert would do. It takes no lock, the
// same posture as Get and List: a scan is a reader, not a writer, and
// does not contend with an in-progress Put.
func (s *Store) Verify(ctx context.Context) (CorruptionReport, error) {
	metas, err := s.List(ctx, ListFilter{})
	if err != nil {
		return CorruptionReport{}, fmt.Errorf("store: verify: list snapshots: %w", err)
	}

	report := CorruptionReport{SnapshotCount: len(metas)}
	for _, meta := range metas {
		if _, err := s.Get(ctx, meta.ID); err != nil {
			report.Corrupt = append(report.Corrupt, CorruptSnapshot{ID: meta.ID, Err: err.Error()})
		}
	}
	return report, nil
}

// Quarantine closes the store and renames its directory to a sibling
// path, "<path>.corrupt.<unix-nanosecond timestamp>" — a same-
// filesystem rename, not a copy, so it is atomic and cheap regardless
// of store size. Nothing is ever deleted, per architecture.md. The
// Store is unusable after this call, the same as after Close.
func (s *Store) Quarantine() (string, error) {
	path := s.path
	if err := s.Close(); err != nil {
		return "", fmt.Errorf("store: quarantine: close: %w", err)
	}
	return QuarantinePath(path)
}

// QuarantinePath quarantines a store directory that could not even be
// opened — a git-repository- or SQLite-level failure that predates a
// Store.Open succeeding, so there is no live handle to close first.
// It is also what Quarantine calls once its own Store is closed.
func QuarantinePath(path string) (string, error) {
	dest := fmt.Sprintf("%s.corrupt.%d", path, time.Now().UnixNano())
	if err := os.Rename(path, dest); err != nil {
		return "", fmt.Errorf("store: quarantine %s: %w", path, err)
	}
	return dest, nil
}
