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

func TestRunListShowsSnapshots(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	cfg := config.Default()
	if _, err := snapshot.Take(context.Background(), st, cfg, model.TriggerManual, "before deploy"); err != nil {
		t.Fatalf("take snapshot: %v", err)
	}
	_ = st.Close()

	var out bytes.Buffer
	if err := runList(context.Background(), &out, storePath, store.ListFilter{}, false); err != nil {
		t.Fatalf("runList: %v", err)
	}
	if !strings.Contains(out.String(), "before deploy") {
		t.Fatalf("expected the labelled snapshot in the listing, got: %s", out.String())
	}
}

func TestRunListWithNoSnapshots(t *testing.T) {
	storePath := newCmdStorePath(t)
	if _, err := store.Init(storePath); err != nil {
		t.Fatalf("init store: %v", err)
	}

	var out bytes.Buffer
	if err := runList(context.Background(), &out, storePath, store.ListFilter{}, false); err != nil {
		t.Fatalf("runList: %v", err)
	}
	if !strings.Contains(out.String(), "No snapshots yet") {
		t.Fatalf("expected the no-snapshots message, got: %s", out.String())
	}
}
