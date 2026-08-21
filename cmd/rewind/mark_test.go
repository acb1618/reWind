package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// missingConfigPath points Load at nothing, so every command test
// below runs against config.Default() without writing a config.toml
// of its own.
func missingConfigPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "config.toml")
}

func newCmdStorePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "rewind-store")
}

func TestRunMark(t *testing.T) {
	tests := []struct {
		name    string
		label   string
		wantErr string
	}{
		{name: "labels the snapshot", label: "before deploy"},
		{name: "empty label is rejected", label: "", wantErr: "must not be empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storePath := newCmdStorePath(t)
			var out bytes.Buffer

			err := runMark(context.Background(), &out, missingConfigPath(t), storePath, tt.label)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("runMark error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("runMark: %v", err)
			}

			id := model.SnapshotID(strings.TrimSpace(out.String()))
			st, err := store.Open(storePath)
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			defer func() { _ = st.Close() }()

			got, err := st.Get(context.Background(), id)
			if err != nil {
				t.Fatalf("Get(%s): %v", id, err)
			}
			if got.Trigger != model.TriggerManual {
				t.Errorf("Trigger = %q, want %q", got.Trigger, model.TriggerManual)
			}
			if got.Label != tt.label {
				t.Errorf("Label = %q, want %q", got.Label, tt.label)
			}
		})
	}
}
