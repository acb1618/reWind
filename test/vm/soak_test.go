//go:build integration

package vm

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestSoak_24Hour is the nightly-only long-running counterpart to the
// ten scenario tests. It is gated behind REWIND_VM_SOAK=1 so a plain
// `make integration` (or `-run .` in CI's per-PR vm-integration job)
// skips it instantly instead of running a 24-hour test on every pull
// request — only .github/workflows/soak.yml sets that variable, on its
// nightly schedule.
//
// It boots one VM, enables rewind.service and rewind.timer for real,
// and lets automatic snapshotting run continuously for 24 wall-clock
// hours with periodic host-side config touches to exercise both the
// fsevent and interval triggers repeatedly — the kind of sustained-load
// question ("does the 128 MiB MemoryMax ceiling hold over thousands of
// cycles, does the store grow unboundedly") a two-minute scenario
// cannot answer. See .claude/rules/testing.md.
func TestSoak_24Hour(t *testing.T) {
	if os.Getenv("REWIND_VM_SOAK") != "1" {
		t.Skip("set REWIND_VM_SOAK=1 to run the 24h soak (see .github/workflows/soak.yml)")
	}

	v, ctx := newScenarioVM(t)

	if _, stderr, err := v.Run(ctx, "sudo systemctl enable --now rewind.timer rewind.service"); err != nil {
		t.Fatalf("enable rewind.timer/rewind.service: %v (%s)", err, stderr)
	}

	const soakDuration = 24 * time.Hour
	const touchInterval = 20 * time.Minute
	deadline := time.Now().Add(soakDuration)

	for time.Now().Before(deadline) {
		// Touching a watched file gives the fsevent trigger something
		// to debounce and fire on, on top of the interval trigger's
		// own 15-minute timer.
		touchCmd := `sudo sh -c 'echo "# soak $(date -u +%s)" >> /etc/hosts'`
		if _, stderr, err := v.Run(ctx, touchCmd); err != nil {
			// A single dropped TCP flow across a wall-clock day is a
			// harness event, not a product failure, and it must not be
			// reported as one: rebuild the control channel once and
			// only give up if the guest is genuinely gone. Keepalives
			// (see ssh.go) are what stop the twenty-minute sleep below
			// from causing this in the first place; this is the belt to
			// their braces, over a window long enough that "unlikely"
			// stops being a useful word.
			if rerr := v.Reconnect(ctx, 60*time.Second); rerr != nil {
				t.Fatalf("touch watched file: %v (%s); reconnect also failed: %v", err, stderr, rerr)
			}
			if _, stderr, err := v.Run(ctx, touchCmd); err != nil {
				t.Fatalf("touch watched file after reconnect: %v (%s)", err, stderr)
			}
		}
		if !v.Reachable(ctx, 15*time.Second) {
			t.Fatal("guest became unreachable mid-soak")
		}
		time.Sleep(touchInterval)
	}

	journal, _, err := v.Run(ctx, "sudo journalctl -u rewind.service --no-pager")
	if err != nil {
		t.Fatalf("read rewind.service journal: %v", err)
	}
	if strings.Contains(strings.ToLower(journal), "panic") {
		t.Fatalf("rewind.service journal shows a panic during the soak:\n%s", journal)
	}

	restartsOut, _, err := v.Run(ctx, "systemctl show rewind.service --property=NRestarts --value")
	if err != nil {
		t.Fatalf("read NRestarts: %v", err)
	}
	restarts := strings.TrimSpace(restartsOut)
	if restarts != "0" && restarts != "1" {
		t.Fatalf("rewind.service restarted %s times during the soak, want at most 1", restarts)
	}

	sizeOut, _, err := v.Run(ctx, "sudo du -sb /var/lib/rewind | cut -f1")
	if err != nil {
		t.Fatalf("measure store size: %v", err)
	}
	t.Logf("store size after the 24h soak: %s bytes", strings.TrimSpace(sizeOut))

	mustReachable(t, ctx, v)
}
