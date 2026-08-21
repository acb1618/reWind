package store

import (
	"context"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestPrune_RetentionBoundaries(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	policy := DefaultRetentionPolicy() // 7d / 30d / 365d

	tests := []struct {
		name       string
		age        time.Duration
		wantKept   bool
		bucketWith time.Duration // if set, another snapshot exists in the same bucket, newer
	}{
		{name: "just inside keep-all (6d23h59m)", age: 6*24*time.Hour + 23*time.Hour + 59*time.Minute, wantKept: true},
		{name: "just outside keep-all (7d00m01s)", age: 7*24*time.Hour + time.Second, wantKept: true}, // sole occupant of its hour bucket
		{name: "just inside hourly (29d)", age: 29 * 24 * time.Hour, wantKept: true},                  // sole occupant of its hour bucket
		{name: "just outside hourly (30d, alone in its day)", age: 30*24*time.Hour + time.Hour, wantKept: true},
		{name: "just inside daily (364d, alone in its day)", age: 364 * 24 * time.Hour, wantKept: true},
		{name: "just outside daily (366d)", age: 366 * 24 * time.Hour, wantKept: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := openTestStore(t)
			s.nowFunc = func() time.Time { return now }

			taken := now.Add(-tt.age)
			facets := map[model.FacetKind]model.Facet{
				model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{}}}),
			}
			id, err := s.Put(context.Background(), testSnapshot(t, taken, "", facets))
			if err != nil {
				t.Fatalf("Put: %v", err)
			}

			result, err := s.Prune(context.Background(), policy)
			if err != nil {
				t.Fatalf("Prune: %v", err)
			}

			stillThere := snapshotRowExists(t, s, id)
			if stillThere != tt.wantKept {
				t.Errorf("age %v: snapshot present = %v, want %v (result=%+v)", tt.age, stillThere, tt.wantKept, result)
			}
		})
	}
}

func TestPrune_HourlyBucket_KeepsOnlyLatest(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	s.nowFunc = func() time.Time { return now }

	// Both fall in the same UTC hour bucket, 10 days ago (inside the
	// hourly retention window).
	hourStart := now.Add(-10 * 24 * time.Hour).Truncate(time.Hour)
	older := putAt(t, s, hourStart.Add(5*time.Minute), model.TriggerInterval, "")
	newer := putAt(t, s, hourStart.Add(50*time.Minute), model.TriggerInterval, "")

	result, err := s.Prune(context.Background(), DefaultRetentionPolicy())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result.Deleted != 1 {
		t.Errorf("Deleted = %d, want 1", result.Deleted)
	}
	if snapshotRowExists(t, s, older) {
		t.Errorf("older snapshot in the same hour bucket should have been pruned")
	}
	if !snapshotRowExists(t, s, newer) {
		t.Errorf("newer snapshot in the same hour bucket should have survived")
	}
}

func TestPrune_DailyBucket_KeepsOnlyLatest(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	s.nowFunc = func() time.Time { return now }

	dayStart := now.Add(-60 * 24 * time.Hour).Truncate(24 * time.Hour)
	older := putAt(t, s, dayStart.Add(1*time.Hour), model.TriggerInterval, "")
	newer := putAt(t, s, dayStart.Add(20*time.Hour), model.TriggerInterval, "")

	result, err := s.Prune(context.Background(), DefaultRetentionPolicy())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result.Deleted != 1 {
		t.Errorf("Deleted = %d, want 1", result.Deleted)
	}
	if snapshotRowExists(t, s, older) {
		t.Errorf("older snapshot in the same day bucket should have been pruned")
	}
	if !snapshotRowExists(t, s, newer) {
		t.Errorf("newer snapshot in the same day bucket should have survived")
	}
}

func TestPrune_NeverPrunesLabelled(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	s.nowFunc = func() time.Time { return now }

	ancient := putAt(t, s, now.Add(-1000*24*time.Hour), model.TriggerManual, "important-checkpoint")

	result, err := s.Prune(context.Background(), DefaultRetentionPolicy())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result.KeptLabelled != 1 {
		t.Errorf("KeptLabelled = %d, want 1", result.KeptLabelled)
	}
	if !snapshotRowExists(t, s, ancient) {
		t.Errorf("labelled snapshot must never be pruned regardless of age")
	}
}

func TestPrune_GarbageCollectsOrphanedFacetItems(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	s.nowFunc = func() time.Time { return now }

	facet := mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{"v": "1"}}})
	old := testSnapshot(t, now.Add(-1000*24*time.Hour), "", map[model.FacetKind]model.Facet{model.FacetPackages: facet})
	if _, err := s.Put(context.Background(), old); err != nil {
		t.Fatalf("Put: %v", err)
	}

	var before int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM facet_item WHERE digest = ?`, facet.Digest).Scan(&before); err != nil {
		t.Fatalf("query facet_item before: %v", err)
	}
	if before == 0 {
		t.Fatalf("expected facet_item rows to exist before prune")
	}

	if _, err := s.Prune(context.Background(), DefaultRetentionPolicy()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	var after int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM facet_item WHERE digest = ?`, facet.Digest).Scan(&after); err != nil {
		t.Fatalf("query facet_item after: %v", err)
	}
	if after != 0 {
		t.Errorf("facet_item rows for a pruned, unreferenced digest = %d, want 0", after)
	}
}

func TestPrune_DoesNotTouchGitHistory(t *testing.T) {
	s := openTestStore(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	s.nowFunc = func() time.Time { return now }

	ancient := putAt(t, s, now.Add(-1000*24*time.Hour), model.TriggerInterval, "")

	if _, err := s.Prune(context.Background(), DefaultRetentionPolicy()); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	// The SQL row is gone...
	if snapshotRowExists(t, s, ancient) {
		t.Fatalf("expected the ancient snapshot's index row to be pruned")
	}
	// ...but the git commit is still there, since Prune is index-only.
	if _, err := s.repo.CommitObject(plumbing.NewHash(string(ancient))); err != nil {
		t.Errorf("expected the pruned snapshot's git commit to still be readable: %v", err)
	}
}

func TestPrune_ZeroPolicyUsesDefaults(t *testing.T) {
	s := openTestStore(t)

	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{}}}),
	}
	id, err := s.Put(context.Background(), testSnapshot(t, time.Now().UTC(), "", facets))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// No nowFunc override here: exercises both the real time.Now()
	// clock and RetentionPolicy{}'s zero-value fallback to
	// DefaultRetentionPolicy's numbers.
	result, err := s.Prune(context.Background(), RetentionPolicy{})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result.Deleted != 0 {
		t.Errorf("Deleted = %d, want 0 for a snapshot taken moments ago", result.Deleted)
	}
	if !snapshotRowExists(t, s, id) {
		t.Errorf("a freshly taken snapshot should survive Prune with default retention")
	}
}

func snapshotRowExists(t *testing.T, s *Store, id model.SnapshotID) bool {
	t.Helper()
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM snapshot WHERE id = ?`, string(id)).Scan(&count); err != nil {
		t.Fatalf("query snapshot existence: %v", err)
	}
	return count > 0
}
