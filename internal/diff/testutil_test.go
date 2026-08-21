package diff

import (
	"sort"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// item builds an item from alternating key/value strings, so a table
// row reads as data rather than as a map literal.
func item(key string, kv ...string) model.Item {
	attrs := model.Attrs{}
	for i := 0; i+1 < len(kv); i += 2 {
		attrs[kv[i]] = kv[i+1]
	}
	return model.Item{Key: model.ItemKey(key), Attrs: attrs}
}

// facet builds a valid, ok facet: items sorted, digest computed,
// CollectedAt in UTC. Anything less would fail model.ValidateFacet,
// and every test here asserts against real facets rather than
// convenient ones.
func facet(t *testing.T, kind model.FacetKind, items ...model.Item) model.Facet {
	t.Helper()
	return facetWithStatus(t, kind, model.FacetOK, items...)
}

func facetWithStatus(t *testing.T, kind model.FacetKind, status model.FacetStatus, items ...model.Item) model.Facet {
	t.Helper()

	sorted := append([]model.Item(nil), items...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })

	f := model.Facet{
		Kind:        kind,
		Status:      status,
		Items:       sorted,
		CollectedAt: time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC),
	}
	if status == model.FacetDegraded {
		f.Err = "the collector did not finish"
	}
	if status != model.FacetUnavailable {
		digest, err := model.DigestFacetItems(sorted)
		if err != nil {
			t.Fatalf("DigestFacetItems: %v", err)
		}
		f.Digest = digest
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("built an invalid facet: %v", err)
	}
	return f
}

// snap wraps facets into a valid snapshot.
func snap(t *testing.T, facets ...model.Facet) model.Snapshot {
	t.Helper()

	byKind := make(map[model.FacetKind]model.Facet, len(facets))
	for _, f := range facets {
		byKind[f.Kind] = f
	}
	s := model.Snapshot{
		TakenAt:   time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC),
		Trigger:   model.TriggerInterval,
		Host:      model.HostInfo{MachineID: "m1", BootID: "b1"},
		SchemaVer: model.SchemaVersion,
		Facets:    byKind,
	}
	if err := model.ValidateSnapshot(s); err != nil {
		t.Fatalf("built an invalid snapshot: %v", err)
	}
	return s
}

// diffFacets is the common shape of a classifier test: one facet
// before, one after, the resulting changes.
func diffFacets(t *testing.T, before, after model.Facet) []model.Change {
	t.Helper()
	changes, err := Diff(snap(t, before), snap(t, after))
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	return changes
}

// onlyChange asserts exactly one change came out and returns it.
func onlyChange(t *testing.T, changes []model.Change) model.Change {
	t.Helper()
	if len(changes) != 1 {
		t.Fatalf("got %d changes, want exactly 1: %+v", len(changes), changes)
	}
	return changes[0]
}

// kindsOf lists the kinds of a change set, for table comparison.
func kindsOf(changes []model.Change) []model.ChangeKind {
	kinds := make([]model.ChangeKind, 0, len(changes))
	for _, c := range changes {
		kinds = append(kinds, c.Kind)
	}
	return kinds
}
