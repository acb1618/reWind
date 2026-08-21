package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustFacet(t *testing.T, kind model.FacetKind, items []model.Item) model.Facet {
	t.Helper()
	digest, err := model.DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	return model.Facet{
		Kind:        kind,
		Status:      model.FacetOK,
		Digest:      digest,
		Items:       items,
		CollectedAt: time.Now().UTC(),
		Duration:    5 * time.Millisecond,
	}
}

// mustDegradedFacet builds a degraded facet that still carries a digest
// over whatever items it managed to gather — per the ADR, a degraded
// facet's additions are still evidence and are stored like any other
// facet's content.
func mustDegradedFacet(t *testing.T, kind model.FacetKind, items []model.Item, errMsg string) model.Facet {
	t.Helper()
	digest, err := model.DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	return model.Facet{
		Kind:        kind,
		Status:      model.FacetDegraded,
		Digest:      digest,
		Items:       items,
		CollectedAt: time.Now().UTC(),
		Duration:    2 * time.Second,
		Err:         errMsg,
	}
}

func testSnapshot(t *testing.T, taken time.Time, label string, facets map[model.FacetKind]model.Facet) model.Snapshot {
	t.Helper()
	return model.Snapshot{
		// The canonical manifest encoding is second precision (RFC3339,
		// per the ADR), so a round trip through the store necessarily
		// truncates sub-second precision. Truncating here keeps the
		// fixture's expectations consistent with what Get() returns.
		TakenAt:   taken.Truncate(time.Second),
		Trigger:   model.TriggerManual,
		Label:     label,
		SchemaVer: model.SchemaVersion,
		Host:      model.HostInfo{Hostname: "test-host", MachineID: "mid1", BootID: "bid1"},
		Facets:    facets,
	}
}

func TestPutGet_RoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		facets map[model.FacetKind]model.Facet
	}{
		{
			name: "single ok facet",
			facets: map[model.FacetKind]model.Facet{
				model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{
					{Key: "pkg:nginx", Attrs: model.Attrs{"version": "1.24.0"}},
				}),
			},
		},
		{
			name: "multiple facets, mixed status",
			facets: map[model.FacetKind]model.Facet{
				model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{
					{Key: "pkg:nginx", Attrs: model.Attrs{"version": "1.24.0"}},
					{Key: "pkg:openssh", Attrs: model.Attrs{"version": "9.6"}},
				}),
				model.FacetServices: mustDegradedFacet(t, model.FacetServices, []model.Item{
					{Key: "unit:sshd.service", Attrs: model.Attrs{"active": "true"}},
				}, "timed out after 5s"),
				model.FacetFirewall: {
					Kind:        model.FacetFirewall,
					Status:      model.FacetUnavailable,
					CollectedAt: time.Now().UTC(),
				},
			},
		},
		{
			name: "empty items on an ok facet",
			facets: map[model.FacetKind]model.Facet{
				model.FacetCron: mustFacet(t, model.FacetCron, []model.Item{}),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := openTestStore(t)
			ctx := context.Background()

			snap := testSnapshot(t, time.Now().UTC(), "", tt.facets)
			id, err := s.Put(ctx, snap)
			if err != nil {
				t.Fatalf("Put: %v", err)
			}

			got, err := s.Get(ctx, id)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}

			if got.ID != id {
				t.Errorf("ID = %q, want %q", got.ID, id)
			}
			if !got.TakenAt.Equal(snap.TakenAt) {
				t.Errorf("TakenAt = %v, want %v", got.TakenAt, snap.TakenAt)
			}
			if got.Trigger != snap.Trigger || got.Host.MachineID != snap.Host.MachineID {
				t.Errorf("got = %+v, want fields matching %+v", got, snap)
			}
			if len(got.Facets) != len(tt.facets) {
				t.Fatalf("got %d facets, want %d", len(got.Facets), len(tt.facets))
			}
			for kind, want := range tt.facets {
				gotFacet, ok := got.Facets[kind]
				if !ok {
					t.Fatalf("missing facet %s", kind)
				}
				if gotFacet.Status != want.Status {
					t.Errorf("facet %s: Status = %v, want %v", kind, gotFacet.Status, want.Status)
				}
				if gotFacet.Digest != want.Digest {
					t.Errorf("facet %s: Digest = %v, want %v", kind, gotFacet.Digest, want.Digest)
				}
				if len(gotFacet.Items) != len(want.Items) {
					t.Errorf("facet %s: got %d items, want %d", kind, len(gotFacet.Items), len(want.Items))
				}
			}
		})
	}
}

func TestPutGet_Chain(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	facets1 := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{"version": "1"}}}),
	}
	id1, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets1))
	if err != nil {
		t.Fatalf("Put 1: %v", err)
	}

	facets2 := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{"version": "2"}}}),
	}
	id2, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets2))
	if err != nil {
		t.Fatalf("Put 2: %v", err)
	}

	got2, err := s.Get(ctx, id2)
	if err != nil {
		t.Fatalf("Get 2: %v", err)
	}
	if got2.Parent != id1 {
		t.Errorf("second snapshot's Parent = %q, want %q", got2.Parent, id1)
	}

	got1, err := s.Get(ctx, id1)
	if err != nil {
		t.Fatalf("Get 1: %v", err)
	}
	if got1.Parent != "" {
		t.Errorf("first snapshot's Parent = %q, want empty", got1.Parent)
	}
}

func TestPut_Dedup(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{"version": "1"}}}),
	}

	id1, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets))
	if err != nil {
		t.Fatalf("Put 1: %v", err)
	}
	id2, err := s.Put(ctx, testSnapshot(t, time.Now().UTC().Add(time.Minute), "", facets))
	if err != nil {
		t.Fatalf("Put 2: %v", err)
	}

	var oid1, oid2 string
	if err := s.db.QueryRow(`SELECT blob_oid FROM facet WHERE snapshot_id = ? AND kind = ?`, string(id1), string(model.FacetPackages)).Scan(&oid1); err != nil {
		t.Fatalf("query blob_oid 1: %v", err)
	}
	if err := s.db.QueryRow(`SELECT blob_oid FROM facet WHERE snapshot_id = ? AND kind = ?`, string(id2), string(model.FacetPackages)).Scan(&oid2); err != nil {
		t.Fatalf("query blob_oid 2: %v", err)
	}
	if oid1 != oid2 {
		t.Errorf("identical facet content produced different blob OIDs: %s vs %s", oid1, oid2)
	}

	var itemRowCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM facet_item WHERE digest = ?`, facets[model.FacetPackages].Digest).Scan(&itemRowCount); err != nil {
		t.Fatalf("query facet_item count: %v", err)
	}
	if itemRowCount != 1 {
		t.Errorf("facet_item rows for shared digest = %d, want 1 (contributed once, not once per snapshot)", itemRowCount)
	}
}

func TestPut_WithLabel_UpdatesLabelRef(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{}}}),
	}
	id, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "pre-revert", facets))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	ref, err := readRef(s.repo, refLabel("pre-revert"))
	if err != nil {
		t.Fatalf("readRef: %v", err)
	}
	if ref == nil {
		t.Fatalf("label ref was not created")
	}
	if ref.Hash().String() != string(id) {
		t.Errorf("label ref = %s, want %s", ref.Hash(), id)
	}
}

func TestGet_NotFound(t *testing.T) {
	s := openTestStore(t)
	_, err := s.Get(context.Background(), model.SnapshotID("0000000000000000000000000000000000000a"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() error = %v, want ErrNotFound", err)
	}
}

func TestPut_ValidatesSnapshot(t *testing.T) {
	s := openTestStore(t)
	_, err := s.Put(context.Background(), model.Snapshot{})
	if err == nil {
		t.Fatalf("expected an error for an invalid snapshot")
	}
}
