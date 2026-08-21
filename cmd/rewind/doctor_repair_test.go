package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

func runRepairCmd(t *testing.T, storePath string, asJSON bool) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runRepair(context.Background(), &out, storePath, asJSON)
	return out.String(), err
}

// TestDoctorRepair_HealthyStore asserts --repair is a no-op against a
// store with nothing wrong with it: it must not quarantine or reinit
// anything just because it was asked to check.
func TestDoctorRepair_HealthyStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := store.Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	id, err := s.Put(context.Background(), model.Snapshot{
		Trigger:   model.TriggerManual,
		SchemaVer: model.SchemaVersion,
		Host:      model.HostInfo{Hostname: "h", MachineID: "m", BootID: "b"},
		Facets: map[model.FacetKind]model.Facet{
			model.FacetPackages: healthyFacet(t),
		},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	got, err := runRepairCmd(t, dir, true)
	if err != nil {
		t.Fatalf("runRepair: %v", err)
	}
	var report repairReport
	if err := json.Unmarshal([]byte(got), &report); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, got)
	}
	if report.Corrupt || report.Repaired {
		t.Fatalf("report = %+v, want corrupt=false repaired=false", report)
	}
	if report.SnapshotCount != 1 {
		t.Fatalf("SnapshotCount = %d, want 1", report.SnapshotCount)
	}

	// Nothing was touched: the original snapshot must still be there.
	reopened, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if _, err := reopened.Get(context.Background(), id); err != nil {
		t.Fatalf("Get original snapshot after a no-op repair: %v", err)
	}
}

// TestDoctorRepair_CorruptSnapshot asserts a store that opens but
// fails Verify gets quarantined and replaced with a fresh, empty
// store, and that the quarantined directory is never deleted.
func TestDoctorRepair_CorruptSnapshot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := store.Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	id, err := s.Put(context.Background(), model.Snapshot{
		Trigger:   model.TriggerManual,
		SchemaVer: model.SchemaVersion,
		Host:      model.HostInfo{Hostname: "h", MachineID: "m", BootID: "b"},
		Facets: map[model.FacetKind]model.Facet{
			model.FacetPackages: healthyFacet(t),
		},
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Corrupt the commit object itself so Verify's Get fails.
	commitPath := filepath.Join(dir, "store", "objects", string(id)[:2], string(id)[2:])
	if err := os.Chmod(commitPath, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := os.Truncate(commitPath, 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	got, err := runRepairCmd(t, dir, true)
	if err != nil {
		t.Fatalf("runRepair: %v", err)
	}
	var report repairReport
	if err := json.Unmarshal([]byte(got), &report); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, got)
	}
	if !report.Corrupt || !report.Repaired {
		t.Fatalf("report = %+v, want corrupt=true repaired=true", report)
	}
	if len(report.CorruptIDs) != 1 || report.CorruptIDs[0] != string(id) {
		t.Fatalf("CorruptIDs = %v, want [%s]", report.CorruptIDs, id)
	}
	if report.QuarantinedTo == "" {
		t.Fatal("QuarantinedTo is empty")
	}
	if _, err := os.Stat(report.QuarantinedTo); err != nil {
		t.Fatalf("quarantined directory missing: %v", err)
	}

	fresh, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open fresh store: %v", err)
	}
	defer func() { _ = fresh.Close() }()
	metas, err := fresh.List(context.Background(), store.ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(metas) != 0 {
		t.Fatalf("fresh store has %d snapshot(s), want 0", len(metas))
	}
}

// TestDoctorRepair_NoStoreYet asserts pointing --repair at a path with
// no store at all behaves like a fresh Init, with no quarantine step
// since there is nothing to quarantine.
func TestDoctorRepair_NoStoreYet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")

	got, err := runRepairCmd(t, dir, true)
	if err != nil {
		t.Fatalf("runRepair: %v", err)
	}
	var report repairReport
	if err := json.Unmarshal([]byte(got), &report); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, got)
	}
	if report.Corrupt || report.Repaired || report.QuarantinedTo != "" {
		t.Fatalf("report = %+v, want no corruption and no quarantine", report)
	}

	s, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store not created at %s: %v", dir, err)
	}
	_ = s.Close()
}

// TestDoctorRepair_UnopenableStore asserts a store that cannot even be
// opened (a corrupted index.db, in this case) is quarantined and
// replaced, the same as a store that opens but fails Verify.
func TestDoctorRepair_UnopenableStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rewind")
	s, err := store.Init(dir)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.db"), []byte("not a database"), 0o600); err != nil {
		t.Fatalf("corrupt index.db: %v", err)
	}

	got, err := runRepairCmd(t, dir, true)
	if err != nil {
		t.Fatalf("runRepair: %v", err)
	}
	var report repairReport
	if err := json.Unmarshal([]byte(got), &report); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, got)
	}
	if report.OpenedOK {
		t.Fatal("OpenedOK = true, want false for an unopenable store")
	}
	if !report.Corrupt || !report.Repaired || report.QuarantinedTo == "" {
		t.Fatalf("report = %+v, want corrupt=true repaired=true with a quarantine path", report)
	}

	fresh, err := store.Open(dir)
	if err != nil {
		t.Fatalf("open fresh store: %v", err)
	}
	_ = fresh.Close()
}

func healthyFacet(t *testing.T) model.Facet {
	t.Helper()
	items := []model.Item{{Key: "pkg:a", Attrs: model.Attrs{"version": "1"}}}
	digest, err := model.DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	return model.Facet{
		Kind:   model.FacetPackages,
		Status: model.FacetOK,
		Digest: digest,
		Items:  items,
	}
}
