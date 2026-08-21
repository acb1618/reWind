package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

func TestRunPruneWithoutApplyDeletesNothing(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	cfg := config.Default()
	if _, err := snapshot.Take(context.Background(), st, cfg, model.TriggerManual, ""); err != nil {
		t.Fatalf("take snapshot: %v", err)
	}
	_ = st.Close()

	var out bytes.Buffer
	policy := store.RetentionPolicy{}
	if err := runPrune(context.Background(), &out, storePath, policy, false); err != nil {
		t.Fatalf("runPrune: %v", err)
	}
	if !strings.Contains(out.String(), "Nothing has been deleted") {
		t.Fatalf("expected the dry-run message, got: %s", out.String())
	}

	st, err = store.Open(storePath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st.Close() }()
	snaps, err := st.List(context.Background(), store.ListFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected the snapshot to survive a dry-run prune, got %d", len(snaps))
	}
}

func TestRunPruneWithApply(t *testing.T) {
	storePath := newCmdStorePath(t)
	if _, err := store.Init(storePath); err != nil {
		t.Fatalf("init store: %v", err)
	}

	var out bytes.Buffer
	policy := store.RetentionPolicy{}
	if err := runPrune(context.Background(), &out, storePath, policy, true); err != nil {
		t.Fatalf("runPrune: %v", err)
	}
	if !strings.Contains(out.String(), "Looked at") {
		t.Fatalf("expected the applied-prune summary, got: %s", out.String())
	}
}
