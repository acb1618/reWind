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

func TestRunShow(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("init store: %v", err)
	}
	cfg := config.Default()
	id, err := snapshot.Take(context.Background(), st, cfg, model.TriggerManual, "before deploy")
	if err != nil {
		t.Fatalf("take snapshot: %v", err)
	}
	_ = st.Close()

	var out bytes.Buffer
	if err := runShow(context.Background(), &out, storePath, id, false); err != nil {
		t.Fatalf("runShow: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, string(id)) || !strings.Contains(got, "before deploy") {
		t.Fatalf("expected the snapshot id and label, got: %s", got)
	}
}

func TestRunShowUnknownID(t *testing.T) {
	storePath := newCmdStorePath(t)
	if _, err := store.Init(storePath); err != nil {
		t.Fatalf("init store: %v", err)
	}

	var out bytes.Buffer
	if err := runShow(context.Background(), &out, storePath, model.SnapshotID("does-not-exist"), false); err == nil {
		t.Fatal("expected an error for an unknown snapshot id")
	}
}
