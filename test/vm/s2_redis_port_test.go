//go:build integration

package vm

import (
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// TestS2_RedisPortExposedPublic is BUILD-PLAN-rewind.md Step 10's S2:
// open port 6379 to 0.0.0.0 and assert CRITICAL severity and correct
// narration. It runs redis-server directly rather than the BUILD-PLAN's
// literal "Redis container" — this was a deliberate substitution
// (confirmed with the user before implementing): the collector's
// ports facet keys off the listening socket, not off Docker, so a bare
// process exercises the same detection surface without adding
// Docker-in-nested-KVM as a CI dependency.
//
// Reachability from outside the guest is checked via `ss` on the guest
// itself rather than dialing the port from the host: this harness's
// QEMU usermode networking only forwards the SSH port (hostfwd), so
// "is 6379 reachable from the public internet" is exactly what the
// ports collector's own public/private/loopback bind classification
// already answers — a second host-forwarded port would test SLIRP,
// not rewind.
func TestS2_RedisPortExposedPublic(t *testing.T) {
	v, ctx := newScenarioVM(t)

	mark(t, ctx, v, "s2-before")

	if _, stderr, err := v.Run(ctx, "sudo redis-server --bind 0.0.0.0 --protected-mode no --daemonize yes --port 6379"); err != nil {
		t.Fatalf("start redis-server bound to 0.0.0.0: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s2-after")

	report := diffJSON(t, ctx, v)
	change := findChangeByKind(t, report, string(model.KindPortOpenedPublic))
	assertSeverity(t, change, "critical")
	assertReversibility(t, change, "refused")
	if change.FixHint == "" {
		t.Fatal("port.opened.public change carries no fix_hint")
	}

	plan := revertPlanJSON(t, ctx, v, change.ID)
	pc := findPlannedChange(t, plan, change.ID)
	if pc.Outcome != "refused" {
		t.Fatalf("revert outcome = %q, want refused", pc.Outcome)
	}
	if pc.Manual == "" {
		t.Fatal("refused change carries no manual fix instructions")
	}

	// Perform the manual fix an operator following fix_hint/manual
	// would, and prove it actually closes the exposure rewind refused
	// to touch itself.
	if _, stderr, err := v.Run(ctx, "sudo pkill redis-server"); err != nil {
		t.Fatalf("stop redis-server: %v (%s)", err, stderr)
	}
	// pkill signals and returns immediately; it does not wait for the
	// target to actually exit and release its socket. redis writes an
	// RDB snapshot on a clean SIGTERM shutdown before it does, so the
	// very next command can still see the port listening. Poll instead
	// of asserting on the first sample.
	closed := false
	var lastStdout string
	for range 20 {
		stdout, _, err := v.Run(ctx, "ss -tln '( sport = :6379 )'")
		if err != nil {
			t.Fatalf("check listening sockets after the manual fix: %v", err)
		}
		lastStdout = stdout
		// ss always prints its column-header line; a data row after it
		// means something is still listening.
		if lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n"); len(lines) <= 1 {
			closed = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !closed {
		t.Fatalf("port 6379 is still listening 10s after the manual fix: %s", lastStdout)
	}

	mark(t, ctx, v, "s2-fixed")
	fixedReport := diffJSON(t, ctx, v)
	for _, c := range fixedReport.Changes {
		if c.Kind == string(model.KindPortOpenedPublic) {
			t.Fatalf("port.opened.public still present after the manual fix: %+v", c)
		}
	}

	mustReachable(t, ctx, v)
}
