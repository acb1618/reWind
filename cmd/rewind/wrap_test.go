package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

func TestRunWrap_ExitCodePassthrough(t *testing.T) {
	tests := []struct {
		name     string
		argv     []string
		wantCode int
	}{
		{name: "successful command", argv: []string{"true"}, wantCode: 0},
		{name: "failing command", argv: []string{"false"}, wantCode: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			err := runWrap(context.Background(), &out, missingConfigPath(t), newCmdStorePath(t), "", tt.argv)

			if tt.wantCode == 0 {
				if err != nil {
					t.Fatalf("runWrap: %v, want nil", err)
				}
				return
			}
			exitErr, ok := err.(*wrapExitError)
			if !ok {
				t.Fatalf("runWrap error = %v (%T), want *wrapExitError", err, err)
			}
			if exitErr.code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", exitErr.code, tt.wantCode)
			}
			if !strings.Contains(out.String(), "wrapped command exited 1") {
				t.Errorf("output = %q, want it to report the exit status", out.String())
			}
		})
	}
}

func TestRunWrap_TakesBeforeAndAfterSnapshotsWithTheLabel(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer

	if err := runWrap(context.Background(), &out, missingConfigPath(t), storePath, "my-change", []string{"true"}); err != nil {
		t.Fatalf("runWrap: %v", err)
	}

	st, err := store.Open(storePath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	list, err := st.List(context.Background(), store.ListFilter{Label: "my-change"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("got %d labelled snapshots, want 2 (begin and end)", len(list))
	}

	var triggers []model.Trigger
	for _, s := range list {
		triggers = append(triggers, s.Trigger)
	}
	if !containsTrigger(triggers, model.TriggerWrapBegin) || !containsTrigger(triggers, model.TriggerWrapEnd) {
		t.Errorf("triggers = %v, want both %q and %q", triggers, model.TriggerWrapBegin, model.TriggerWrapEnd)
	}
}

func containsTrigger(ts []model.Trigger, want model.Trigger) bool {
	for _, t := range ts {
		if t == want {
			return true
		}
	}
	return false
}
