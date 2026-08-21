package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/store"
)

func TestRunInitDeclinedDoesNothing(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer
	if err := runInit(strings.NewReader("n\n"), &out, missingConfigPath(t), storePath, false); err != nil {
		t.Fatalf("runInit: %v", err)
	}
	if !strings.Contains(out.String(), "Nothing was written") {
		t.Fatalf("expected the declined message, got: %s", out.String())
	}
	if _, err := store.Open(storePath); err == nil {
		t.Fatal("expected no store to have been created after declining")
	}
}

func TestRunInitConfirmedCreatesStore(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer
	if err := runInit(strings.NewReader("y\n"), &out, missingConfigPath(t), storePath, false); err != nil {
		t.Fatalf("runInit: %v", err)
	}
	if !strings.Contains(out.String(), "Store ready") {
		t.Fatalf("expected the confirmation message, got: %s", out.String())
	}
	st, err := store.Open(storePath)
	if err != nil {
		t.Fatalf("expected a store to have been created, got: %v", err)
	}
	_ = st.Close()
}

func TestRunInitYesFlagSkipsPrompt(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer
	// No input available at all — if runInit tried to read a prompt
	// answer, this would hang or error.
	if err := runInit(strings.NewReader(""), &out, missingConfigPath(t), storePath, true); err != nil {
		t.Fatalf("runInit: %v", err)
	}
	if _, err := store.Open(storePath); err != nil {
		t.Fatalf("expected the store to be created with --yes, got: %v", err)
	}
}

func TestRunInitDoesNotPrintInternalTerms(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer
	if err := runInit(strings.NewReader("n\n"), &out, missingConfigPath(t), storePath, false); err != nil {
		t.Fatalf("runInit: %v", err)
	}
	for _, term := range []string{"facet", "snapshot delta"} {
		if strings.Contains(strings.ToLower(out.String()), term) {
			t.Fatalf("output used internal term %q: %s", term, out.String())
		}
	}
}
