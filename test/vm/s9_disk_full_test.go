//go:build integration

package vm

import (
	"strings"
	"testing"
	"time"
)

// TestS9_DiskFullDaemonDegradesHostStaysUp is BUILD-PLAN-rewind.md
// Step 10's S9: fill the disk to 100%, assert the daemon degrades and
// the host stays up.
//
// architecture.md describes a "prune once, then go read-only"
// mechanism for a full disk, but no free-space-floor code exists in
// internal/store today (confirmed by reading put.go/prune.go before
// writing this test) — a full disk simply makes the underlying git
// and SQLite writes fail with ENOSPC, which cmd/rewind/snapshot.go
// already logs and swallows, exiting 0. This scenario asserts exactly
// that behavior, per the scope decision made with the user before
// implementing, rather than the not-yet-built mechanism.
func TestS9_DiskFullDaemonDegradesHostStaysUp(t *testing.T) {
	v, ctx := newScenarioVM(t)

	// A healthy snapshot before the disk fills, so there is something
	// real for the "atomic write leaves nothing partial" check below
	// to compare against, and so the store directory already exists.
	mark(t, ctx, v, "s9-before-full")

	// Fill the root filesystem to genuine capacity: dd is expected to
	// fail once space runs out, which is the point — the filler file
	// left behind afterward is however much space could be claimed.
	_, _, _ = v.Run(ctx, "sudo dd if=/dev/zero of=/root/rewind-s9-filler.img bs=1M")

	// Confirmed on a real guest: filling to literal zero bytes free
	// makes SQLite itself fail to open the already-existing index.db
	// ("disk I/O error", from the WAL machinery needing to extend a
	// companion file even just to open) rather than failing later in
	// the collect/write path this scenario means to exercise. That is
	// store.Init's documented "cannot be opened at all" exception
	// (architecture.md, daemon.md) — a real, intentional non-zero-exit
	// case, not the graceful degradation this scenario tests. Give
	// SQLite a few megabytes of headroom to open with; the collect and
	// git-object writes that follow need far more than that, so they
	// still hit ENOSPC and still exercise the log-and-swallow path.
	// The disk still reads as ~100% full to df either way.
	if _, stderr, err := v.Run(ctx, "sudo truncate -s -16M /root/rewind-s9-filler.img"); err != nil {
		t.Fatalf("free up headroom for the store to open: %v (%s)", err, stderr)
	}

	pctOut, _, err := v.Run(ctx, "df --output=pcent / | tail -1")
	if err != nil {
		t.Fatalf("df after filling disk: %v", err)
	}
	pct := strings.TrimSuffix(strings.TrimSpace(pctOut), "%")
	if pct != "100" && pct != "99" {
		t.Fatalf("root filesystem usage = %s%%, want it filled to ~100%%", pct)
	}

	// Simulate what rewind.timer would eventually do, without waiting
	// out its real 15-minute period.
	_, _, _ = v.Run(ctx, "sudo systemctl start rewind-snapshot.service")

	if _, _, err := v.Run(ctx, "systemctl is-failed rewind-snapshot.service"); err == nil {
		// cmd/rewind/snapshot.go swallows a failure to collect/persist,
		// but store.Init errors are a documented exception ("a store
		// that cannot be opened at all" is genuine misuse, not a
		// snapshot failure) and propagate as a non-zero exit, which a
		// oneshot unit reports as failed regardless of what caused it.
		// Capture the exit status/journal rather than asserting blind,
		// so a real fix can be scoped to whichever of those two this
		// actually was instead of guessing.
		status, _, _ := v.Run(ctx, "systemctl show rewind-snapshot.service "+
			"--property=ExecMainStatus,ExecMainCode,Result")
		journal, _, _ := v.Run(ctx, "sudo journalctl -u rewind-snapshot.service --no-pager -n 30")
		t.Fatalf("rewind-snapshot.service reports failed; a snapshot failure must exit 0, "+
			"never mark the unit failed. %s\n%s", strings.TrimSpace(status), journal)
	}

	journal, _, err := v.Run(ctx, "sudo journalctl -u rewind-snapshot.service --no-pager -n 50")
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	if strings.Contains(strings.ToLower(journal), "panic") {
		t.Fatalf("journal shows a panic during the disk-full snapshot attempt:\n%s", journal)
	}

	mustReachable(t, ctx, v)

	// The atomic write order (objects, then ref, then index row) means
	// a write that failed partway through must leave nothing readable
	// as a snapshot — the disk-full store must still verify clean.
	report := doctorRepairJSON(t, ctx, v, "/var/lib/rewind")
	if report.Corrupt {
		t.Fatalf("store is corrupt after a disk-full snapshot attempt: %+v", report)
	}

	// Recovery: free the space back up and confirm a real snapshot
	// succeeds again — proving the box recovers, not merely survives.
	if _, stderr, err := v.Run(ctx, "sudo rm -f /root/rewind-s9-filler.img"); err != nil {
		t.Fatalf("remove filler file: %v (%s)", err, stderr)
	}
	time.Sleep(2 * time.Second)
	if _, stderr, err := v.RunRewind(ctx, "mark", "s9-after-recovery"); err != nil {
		t.Fatalf("snapshot after recovery: %v (%s)", err, stderr)
	}

	mustReachable(t, ctx, v)
}
