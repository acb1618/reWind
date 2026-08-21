package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

func TestRunSnapshot(t *testing.T) {
	tests := []model.Trigger{model.TriggerInterval, model.TriggerAPT}

	for _, trigger := range tests {
		t.Run(string(trigger), func(t *testing.T) {
			storePath := newCmdStorePath(t)
			var out bytes.Buffer

			if err := runSnapshot(context.Background(), &out, missingConfigPath(t), storePath, trigger); err != nil {
				t.Fatalf("runSnapshot: %v", err)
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
			if got.Trigger != trigger {
				t.Errorf("Trigger = %q, want %q", got.Trigger, trigger)
			}
		})
	}
}

// TestRunSnapshot_BadConfigStillFailsHard confirms the always-exit-0
// rule applies to a *snapshot* failure only, never to genuine misuse:
// an unreadable/malformed config must still be a real error, since
// that is exactly the class of failure the daemon rules carve out.
func TestRunSnapshot_BadConfigStillFailsHard(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(configPath, []byte("[configs\nwatch = "), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var out bytes.Buffer
	err := runSnapshot(context.Background(), &out, configPath, newCmdStorePath(t), model.TriggerInterval)
	if err == nil {
		t.Fatal("runSnapshot: expected an error for a malformed config, got nil")
	}
}
