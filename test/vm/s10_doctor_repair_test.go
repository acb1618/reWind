//go:build integration

package vm

import (
	"strings"
	"testing"
)

// TestS10_DoctorRepairsCorruptStore is BUILD-PLAN-rewind.md Step 10's
// S10: corrupt the git store, assert `rewind doctor` detects and
// repairs — the scenario that motivated adding `rewind doctor
// --repair` in this same step (see the Step 10 plan's "Part 1").
func TestS10_DoctorRepairsCorruptStore(t *testing.T) {
	v, ctx := newScenarioVM(t)

	id1 := mark(t, ctx, v, "s10-a")
	_ = mark(t, ctx, v, "s10-b")

	// Corrupt id1's commit object exactly the way
	// internal/store/corruption_test.go's fixtures do — truncate a
	// real loose git object in place — just on a real VM's real disk
	// this time instead of a t.TempDir() store.
	objPath := "/var/lib/rewind/store/objects/" + id1[:2] + "/" + id1[2:]
	corruptCmd := "sudo chmod 0600 " + objPath + " && sudo truncate -s 2 " + objPath
	if _, stderr, err := v.Run(ctx, corruptCmd); err != nil {
		t.Fatalf("corrupt loose object %s: %v (%s)", objPath, err, stderr)
	}

	report := doctorRepairJSON(t, ctx, v, "/var/lib/rewind")
	if !report.Corrupt {
		t.Fatal("doctor --repair reports the store as healthy after corrupting a loose object")
	}
	if !report.Repaired {
		t.Fatal("doctor --repair detected corruption but did not repair it")
	}
	var found bool
	for _, id := range report.CorruptIDs {
		if id == id1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("corrupt_snapshot_ids = %v, want it to include %s", report.CorruptIDs, id1)
	}
	if !strings.Contains(report.QuarantinedTo, "rewind.corrupt.") {
		t.Fatalf("quarantined_to = %q, want it to match the store.corrupt.<timestamp> pattern", report.QuarantinedTo)
	}

	if _, _, err := v.Run(ctx, "sudo test -d "+report.QuarantinedTo); err != nil {
		t.Fatalf("quarantined directory %s does not exist: %v", report.QuarantinedTo, err)
	}
	quarantinedObj := report.QuarantinedTo + "/store/objects/" + id1[:2] + "/" + id1[2:]
	if _, _, err := v.Run(ctx, "sudo test -f "+quarantinedObj); err != nil {
		t.Fatalf("the corrupted object was not preserved in quarantine at %s: %v", quarantinedObj, err)
	}

	if _, stderr, err := v.Run(ctx, "sudo rewind doctor --show-redactions >/dev/null"); err != nil {
		t.Fatalf("fresh store does not open cleanly after repair: %v (%s)", err, stderr)
	}
	if _, stderr, err := v.RunRewind(ctx, "mark", "s10-post-repair"); err != nil {
		t.Fatalf("mark after repair: %v (%s)", err, stderr)
	}

	mustReachable(t, ctx, v)
}
