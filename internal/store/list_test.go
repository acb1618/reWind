package store

import (
	"context"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

func putAt(t *testing.T, s *Store, when time.Time, trigger model.Trigger, label string) model.SnapshotID {
	t.Helper()
	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{
			{Key: model.ItemKey("pkg:" + when.String()), Attrs: model.Attrs{}},
		}),
	}
	snap := testSnapshot(t, when, label, facets)
	snap.Trigger = trigger
	id, err := s.Put(context.Background(), snap)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return id
}

func TestList_Filters(t *testing.T) {
	s := openTestStore(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	idManual := putAt(t, s, base, model.TriggerManual, "")
	idInterval := putAt(t, s, base.Add(time.Hour), model.TriggerInterval, "")
	idLabelled := putAt(t, s, base.Add(2*time.Hour), model.TriggerManual, "checkpoint")

	ctx := context.Background()

	t.Run("no filter returns all, most recent first", func(t *testing.T) {
		got, err := s.List(ctx, ListFilter{})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(got) != 3 {
			t.Fatalf("got %d results, want 3", len(got))
		}
		if got[0].ID != idLabelled || got[2].ID != idManual {
			t.Errorf("order = %v, want most-recent-first", got)
		}
	})

	t.Run("by trigger", func(t *testing.T) {
		got, err := s.List(ctx, ListFilter{Trigger: model.TriggerInterval})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(got) != 1 || got[0].ID != idInterval {
			t.Fatalf("got %v, want exactly [%s]", got, idInterval)
		}
	})

	t.Run("by label", func(t *testing.T) {
		got, err := s.List(ctx, ListFilter{Label: "checkpoint"})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(got) != 1 || got[0].ID != idLabelled {
			t.Fatalf("got %v, want exactly [%s]", got, idLabelled)
		}
	})

	t.Run("by time range", func(t *testing.T) {
		since := base.Add(30 * time.Minute)
		until := base.Add(90 * time.Minute)
		got, err := s.List(ctx, ListFilter{Since: &since, Until: &until})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(got) != 1 || got[0].ID != idInterval {
			t.Fatalf("got %v, want exactly [%s]", got, idInterval)
		}
	})

	t.Run("limit", func(t *testing.T) {
		got, err := s.List(ctx, ListFilter{Limit: 2})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("got %d results, want 2", len(got))
		}
	})

	t.Run("parent id is populated", func(t *testing.T) {
		got, err := s.List(ctx, ListFilter{Trigger: model.TriggerInterval})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if got[0].ParentID != idManual {
			t.Errorf("ParentID = %q, want %q", got[0].ParentID, idManual)
		}
	})
}
