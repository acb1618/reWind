package main

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// diffItem and diffFacet mirror internal/diff's own test helpers: a
// facet valid enough to pass model.ValidateFacet, built from a plain
// list of items rather than a map literal so a test case reads as
// data.
func diffItem(key string, kv ...string) model.Item {
	attrs := model.Attrs{}
	for i := 0; i+1 < len(kv); i += 2 {
		attrs[kv[i]] = kv[i+1]
	}
	return model.Item{Key: model.ItemKey(key), Attrs: attrs}
}

func diffFacet(t *testing.T, kind model.FacetKind, items ...model.Item) model.Facet {
	t.Helper()
	sorted := append([]model.Item(nil), items...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	f := model.Facet{Kind: kind, Status: model.FacetOK, Items: sorted, CollectedAt: time.Now().UTC()}
	digest, err := model.DigestFacetItems(sorted)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	f.Digest = digest
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("built an invalid facet: %v", err)
	}
	return f
}

// putSnapshot persists a snapshot taken at takenAt with the given
// facets and returns its id.
func putSnapshot(t *testing.T, st *store.Store, takenAt time.Time, facets ...model.Facet) model.SnapshotID {
	t.Helper()
	byKind := make(map[model.FacetKind]model.Facet, len(facets))
	for _, f := range facets {
		byKind[f.Kind] = f
	}
	s := model.Snapshot{
		TakenAt:   takenAt,
		Trigger:   model.TriggerInterval,
		Host:      model.HostInfo{MachineID: "m1", BootID: "b1"},
		SchemaVer: model.SchemaVersion,
		Facets:    byKind,
	}
	if err := model.ValidateSnapshot(s); err != nil {
		t.Fatalf("built an invalid snapshot: %v", err)
	}
	id, err := st.Put(context.Background(), s)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return id
}

// seedTwoSnapshots writes an older snapshot with redis-tools absent
// and a newer one with it installed, so every diff in this file has a
// real, narratable change to find.
func seedTwoSnapshots(t *testing.T, st *store.Store) (older, newer model.SnapshotID) {
	t.Helper()
	before := diffFacet(t, model.FacetPackages)
	after := diffFacet(t, model.FacetPackages, diffItem("pkg:dpkg:redis-tools", "source", "dpkg", "version", "7.0.15-1", "status", "install ok installed"))

	older = putSnapshot(t, st, time.Now().UTC().Add(-2*time.Hour), before)
	newer = putSnapshot(t, st, time.Now().UTC(), after)
	return older, newer
}

func TestRunDiff_DefaultWindow(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	seedTwoSnapshots(t, st)
	_ = st.Close()

	var out bytes.Buffer
	if err := runDiff(context.Background(), &out, missingConfigPath(t), storePath, windowOpts{}, false, false); err != nil {
		t.Fatalf("runDiff: %v", err)
	}

	got := out.String()
	if !strings.Contains(got, "A new package") {
		t.Errorf("output missing the expected headline, got:\n%s", got)
	}
	if !strings.Contains(got, "redis-tools") {
		t.Errorf("output missing the package name, got:\n%s", got)
	}
}

func TestRunDiff_Verbose(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	seedTwoSnapshots(t, st)
	_ = st.Close()

	var out bytes.Buffer
	if err := runDiff(context.Background(), &out, missingConfigPath(t), storePath, windowOpts{}, true, false); err != nil {
		t.Fatalf("runDiff: %v", err)
	}

	got := out.String()
	if !strings.Contains(got, "Fix:") {
		t.Errorf("verbose output missing the fix hint line, got:\n%s", got)
	}
	if !strings.Contains(got, "Affects:") {
		t.Errorf("verbose output missing the blast line, got:\n%s", got)
	}
}

func TestRunDiff_JSON(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	seedTwoSnapshots(t, st)
	_ = st.Close()

	var out bytes.Buffer
	if err := runDiff(context.Background(), &out, missingConfigPath(t), storePath, windowOpts{}, false, true); err != nil {
		t.Fatalf("runDiff: %v", err)
	}

	var report jsonReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out.String())
	}
	if len(report.Changes) != 1 {
		t.Fatalf("Changes = %d, want 1", len(report.Changes))
	}
	c := report.Changes[0]
	if c.Kind != "package.installed" {
		t.Errorf("Kind = %q, want package.installed", c.Kind)
	}
	if c.Headline == "" {
		t.Error("Headline is empty")
	}
	if c.FixHint == "" {
		t.Error("FixHint is empty")
	}
}

func TestRunDiff_Between(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	older, newer := seedTwoSnapshots(t, st)
	_ = st.Close()

	var out bytes.Buffer
	opts := windowOpts{between: string(older) + "," + string(newer)}
	if err := runDiff(context.Background(), &out, missingConfigPath(t), storePath, opts, false, false); err != nil {
		t.Fatalf("runDiff: %v", err)
	}
	if !strings.Contains(out.String(), "redis-tools") {
		t.Errorf("output missing the package name, got:\n%s", out.String())
	}
}

func TestRunDiff_Since(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	seedTwoSnapshots(t, st)
	_ = st.Close()

	var out bytes.Buffer
	opts := windowOpts{since: "1h"}
	if err := runDiff(context.Background(), &out, missingConfigPath(t), storePath, opts, false, false); err != nil {
		t.Fatalf("runDiff: %v", err)
	}
	if !strings.Contains(out.String(), "redis-tools") {
		t.Errorf("output missing the package name, got:\n%s", out.String())
	}
}

func TestRunDiff_NoChanges(t *testing.T) {
	storePath := newCmdStorePath(t)
	st, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	f := diffFacet(t, model.FacetPackages)
	putSnapshot(t, st, time.Now().UTC().Add(-time.Hour), f)
	putSnapshot(t, st, time.Now().UTC(), f)
	_ = st.Close()

	var out bytes.Buffer
	if err := runDiff(context.Background(), &out, missingConfigPath(t), storePath, windowOpts{}, false, false); err != nil {
		t.Fatalf("runDiff: %v", err)
	}
	if !strings.Contains(out.String(), "No changes.") {
		t.Errorf("expected \"No changes.\", got:\n%s", out.String())
	}
}

func TestWindowOpts_Validate(t *testing.T) {
	tests := []struct {
		name    string
		opts    windowOpts
		wantErr bool
	}{
		{name: "none set", opts: windowOpts{}},
		{name: "only since", opts: windowOpts{since: "24h"}},
		{name: "only between", opts: windowOpts{between: "a,b"}},
		{name: "only last-session", opts: windowOpts{lastSession: true}},
		{name: "since and between", opts: windowOpts{since: "24h", between: "a,b"}, wantErr: true},
		{name: "since and last-session", opts: windowOpts{since: "24h", lastSession: true}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.opts.validate()
			if tt.wantErr && err == nil {
				t.Error("expected an error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}
