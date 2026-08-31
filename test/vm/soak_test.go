//go:build integration

package vm

import (
	"context"
	"fmt"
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

	// The guest has to outlive the soak itself. `newScenarioVM`'s
	// ten-minute lifetime is also QEMU's, so booting under it would have
	// the kernel killed twenty-three hours before the last assertion —
	// and the first thing the test would notice is an EOF from SSH,
	// which reads as "the box died" rather than "the harness shot it".
	// The slack is for the setup and the closing assertions; it stays
	// inside the workflow's own `go test -timeout 25h` so an overrun
	// fails here, with a message, rather than as a test-binary timeout.
	const soakDuration = 24 * time.Hour
	const soakSlack = 30 * time.Minute
	const touchInterval = 20 * time.Minute
	// commandBudget bounds one guest command. The soak context is a day
	// wide, which is right for the guest and useless as a per-command
	// timeout: a single wedged `sudo` would otherwise hang the run until
	// the test binary's own timeout killed it with nothing to show.
	const commandBudget = 60 * time.Second

	v, ctx := newScenarioVMFor(t, soakDuration+soakSlack)

	if err := runBounded(ctx, v, commandBudget,
		"sudo systemctl enable --now rewind.timer rewind.service"); err != nil {
		t.Fatalf("enable rewind.timer/rewind.service: %v", err)
	}

	deadline := time.Now().Add(soakDuration)

	for time.Now().Before(deadline) {
		// Touching a watched file gives the fsevent trigger something
		// to debounce and fire on, on top of the interval trigger's
		// own 15-minute timer.
		touchCmd := `sudo sh -c 'echo "# soak $(date -u +%s)" >> /etc/hosts'`
		if err := runBounded(ctx, v, commandBudget, touchCmd); err != nil {
			// A single dropped TCP flow across a wall-clock day is a
			// harness event, not a product failure, and it must not be
			// reported as one: rebuild the control channel once and
			// only give up if the guest is genuinely gone. Keepalives
			// (see ssh.go) are what stop the twenty-minute sleep below
			// from causing this in the first place; this is the belt to
			// their braces, over a window long enough that "unlikely"
			// stops being a useful word.
			if rerr := v.Reconnect(ctx, 60*time.Second); rerr != nil {
				t.Fatalf("touch watched file: %v; reconnect also failed: %v", err, rerr)
			}
			if err := runBounded(ctx, v, commandBudget, touchCmd); err != nil {
				t.Fatalf("touch watched file after reconnect: %v", err)
			}
		}
		if !v.Reachable(ctx, 15*time.Second) {
			t.Fatal("guest became unreachable mid-soak")
		}
		time.Sleep(touchInterval)
	}

	journal, err := outputBounded(ctx, v, commandBudget, "sudo journalctl -u rewind.service --no-pager")
	if err != nil {
		t.Fatalf("read rewind.service journal: %v", err)
	}
	if strings.Contains(strings.ToLower(journal), "panic") {
		t.Fatalf("rewind.service journal shows a panic during the soak:\n%s", journal)
	}

	restartsOut, err := outputBounded(ctx, v, commandBudget, "systemctl show rewind.service --property=NRestarts --value")
	if err != nil {
		t.Fatalf("read NRestarts: %v", err)
	}
	restarts := strings.TrimSpace(restartsOut)
	if restarts != "0" && restarts != "1" {
		t.Fatalf("rewind.service restarted %s times during the soak, want at most 1", restarts)
	}

	sizeOut, err := outputBounded(ctx, v, commandBudget, "sudo du -sb /var/lib/rewind | cut -f1")
	if err != nil {
		t.Fatalf("measure store size: %v", err)
	}
	t.Logf("store size after the 24h soak: %s bytes", strings.TrimSpace(sizeOut))

	mustReachable(t, ctx, v)
}

// outputBounded runs one command against the guest under its own
// timeout, carved out of the soak's day-wide context, and returns its
// stdout. Any stderr the command produced is folded into the error, so
// a caller reporting the failure never has to carry a second value it
// only uses on the sad path.
func outputBounded(ctx context.Context, v *VM, budget time.Duration, cmd string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	stdout, stderr, err := v.Run(cmdCtx, cmd)
	if err != nil {
		if s := strings.TrimSpace(stderr); s != "" {
			return stdout, fmt.Errorf("%w (%s)", err, s)
		}
		return stdout, err
	}
	return stdout, nil
}

// runBounded is outputBounded for a command run for its effect rather
// than its output.
func runBounded(ctx context.Context, v *VM, budget time.Duration, cmd string) error {
	_, err := outputBounded(ctx, v, budget, cmd)
	return err
}
