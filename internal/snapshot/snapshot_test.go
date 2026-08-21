package snapshot

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := store.Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestTake(t *testing.T) {
	tests := []struct {
		name    string
		trigger model.Trigger
		label   string
	}{
		{name: "interval trigger, no label", trigger: model.TriggerInterval},
		{name: "manual trigger carries its label", trigger: model.TriggerManual, label: "before deploy"},
		{name: "wrap begin", trigger: model.TriggerWrapBegin},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := openTestStore(t)
			cfg := config.Default()

			id, err := Take(context.Background(), st, cfg, tt.trigger, tt.label)
			if err != nil {
				t.Fatalf("Take: %v", err)
			}
			if id == "" {
				t.Fatal("Take returned an empty SnapshotID")
			}

			got, err := st.Get(context.Background(), id)
			if err != nil {
				t.Fatalf("Get(%s): %v", id, err)
			}
			if got.Trigger != tt.trigger {
				t.Errorf("Trigger = %q, want %q", got.Trigger, tt.trigger)
			}
			if got.Label != tt.label {
				t.Errorf("Label = %q, want %q", got.Label, tt.label)
			}
			if got.SchemaVer != model.SchemaVersion {
				t.Errorf("SchemaVer = %d, want %d", got.SchemaVer, model.SchemaVersion)
			}
			if len(got.Facets) == 0 {
				t.Error("Facets is empty; expected one entry per collector")
			}
		})
	}
}

// TestTake_ParentChainsAcrossCalls exercises that store.Put (not Take
// itself) links each snapshot to the one before it: Take does not set
// Parent, and does not need to.
func TestTake_ParentChainsAcrossCalls(t *testing.T) {
	st := openTestStore(t)
	cfg := config.Default()
	ctx := context.Background()

	first, err := Take(ctx, st, cfg, model.TriggerManual, "first")
	if err != nil {
		t.Fatalf("Take (first): %v", err)
	}
	second, err := Take(ctx, st, cfg, model.TriggerManual, "second")
	if err != nil {
		t.Fatalf("Take (second): %v", err)
	}

	got, err := st.Get(ctx, second)
	if err != nil {
		t.Fatalf("Get(second): %v", err)
	}
	if got.Parent != first {
		t.Errorf("second snapshot's Parent = %q, want %q", got.Parent, first)
	}
}
