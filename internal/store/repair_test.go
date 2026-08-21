package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestVerify(t *testing.T) {
	tests := []struct {
		name string
		// corrupt, if non-nil, corrupts targetID's data in place. The
		// test always writes a second, untouched snapshot alongside it
		// so a false positive on the healthy one would be caught too.
		corrupt func(t *testing.T, s *Store, targetID model.SnapshotID)
	}{
		{name: "healthy store"},
		{
			name: "truncated facet blob",
			corrupt: func(t *testing.T, s *Store, targetID model.SnapshotID) {
				t.Helper()
				var blobOID string
				if err := s.db.QueryRow(`SELECT blob_oid FROM facet WHERE snapshot_id = ? AND kind = ?`,
					string(targetID), string(model.FacetPackages)).Scan(&blobOID); err != nil {
					t.Fatalf("query blob_oid: %v", err)
				}
				truncateLooseObject(t, looseObjectPath(s.storeDir(), blobOID), 3)
			},
		},
		{
			name: "corrupt manifest object",
			corrupt: func(t *testing.T, s *Store, targetID model.SnapshotID) {
				t.Helper()
				commit, err := s.repo.CommitObject(plumbing.NewHash(string(targetID)))
				if err != nil {
					t.Fatalf("CommitObject: %v", err)
				}
				tree, err := commit.Tree()
				if err != nil {
					t.Fatalf("Tree: %v", err)
				}
				entry, err := tree.FindEntry("manifest.json")
				if err != nil {
					t.Fatalf("FindEntry(manifest.json): %v", err)
				}
				truncateLooseObject(t, looseObjectPath(s.storeDir(), entry.Hash.String()), 2)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := openTestStore(t)
			ctx := context.Background()

			// Distinct content per snapshot is load-bearing here: two
			// Puts with byte-identical facet items produce the same git
			// blob (content-addressed storage), so corrupting "the
			// target's" blob would corrupt the healthy snapshot too and
			// the isolation this test checks for would be untestable.
			healthyFacets := map[model.FacetKind]model.Facet{
				model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{
					{Key: "pkg:a", Attrs: model.Attrs{"version": "1"}},
				}),
			}
			targetFacets := map[model.FacetKind]model.Facet{
				model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{
					{Key: "pkg:a", Attrs: model.Attrs{"version": "2"}},
				}),
			}
			healthyID, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", healthyFacets))
			if err != nil {
				t.Fatalf("Put healthy snapshot: %v", err)
			}
			targetID, err := s.Put(ctx, testSnapshot(t, time.Now().UTC().Add(time.Minute), "", targetFacets))
			if err != nil {
				t.Fatalf("Put target snapshot: %v", err)
			}

			if tt.corrupt != nil {
				tt.corrupt(t, s, targetID)
			}

			report, err := s.Verify(ctx)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if report.SnapshotCount != 2 {
				t.Fatalf("SnapshotCount = %d, want 2", report.SnapshotCount)
			}

			if tt.corrupt == nil {
				if len(report.Corrupt) != 0 {
					t.Fatalf("Corrupt = %+v, want none", report.Corrupt)
				}
				return
			}
			if len(report.Corrupt) != 1 {
				t.Fatalf("Corrupt = %+v, want exactly 1 entry", report.Corrupt)
			}
			if report.Corrupt[0].ID != targetID {
				t.Fatalf("Corrupt[0].ID = %s, want %s (the healthy snapshot %s must not be reported)",
					report.Corrupt[0].ID, targetID, healthyID)
			}
			if report.Corrupt[0].Err == "" {
				t.Fatal("Corrupt[0].Err is empty, want a description")
			}
		})
	}
}

func TestQuarantine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	ctx := context.Background()
	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{"version": "1"}}}),
	}
	id, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	quarantined, err := s.Quarantine()
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}

	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original store path still exists after Quarantine (stat err = %v)", err)
	}
	wantPrefix := dir + ".corrupt."
	if !strings.HasPrefix(quarantined, wantPrefix) {
		t.Fatalf("quarantined path = %s, want prefix %s", quarantined, wantPrefix)
	}

	// "Never deleted" is a checked fact here, not a rename trusted
	// blindly: open the quarantined directory's bare repo directly and
	// read the known commit back out of it.
	repo, err := git.PlainOpen(filepath.Join(quarantined, "store"))
	if err != nil {
		t.Fatalf("open quarantined git repo: %v", err)
	}
	if _, err := repo.CommitObject(plumbing.NewHash(string(id))); err != nil {
		t.Fatalf("quarantined repo lost commit %s: %v", id, err)
	}

	fresh, err := Init(dir)
	if err != nil {
		t.Fatalf("Init after quarantine: %v", err)
	}
	defer func() { _ = fresh.Close() }()
	metas, err := fresh.List(ctx, ListFilter{})
	if err != nil {
		t.Fatalf("List on fresh store: %v", err)
	}
	if len(metas) != 0 {
		t.Fatalf("fresh store has %d snapshot(s), want 0", len(metas))
	}
}

func TestQuarantinePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Corrupt the SQLite index so a fresh Open fails at the database
	// layer, before Store.Open ever returns a handle for Quarantine to
	// close — this is the "store won't even open" case QuarantinePath
	// exists for.
	if err := os.WriteFile(filepath.Join(dir, "index.db"), []byte("not a database"), 0o600); err != nil {
		t.Fatalf("corrupt index.db: %v", err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("Open succeeded against a corrupted index.db, want an error")
	}

	quarantined, err := QuarantinePath(dir)
	if err != nil {
		t.Fatalf("QuarantinePath: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original path still exists: %v", err)
	}
	if _, err := os.Stat(quarantined); err != nil {
		t.Fatalf("quarantined path missing: %v", err)
	}

	fresh, err := Init(dir)
	if err != nil {
		t.Fatalf("Init after QuarantinePath: %v", err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatalf("Close fresh store: %v", err)
	}
}
