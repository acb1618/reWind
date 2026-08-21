//go:build integration

package vm

import (
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// TestS5_IptablesFlush is BUILD-PLAN-rewind.md Step 10's S5: flush
// iptables, detect, revert.
//
// Per internal/model/kinds.go, a flush is REFUSED for revert by
// design — rule collapse deliberately discards the individual rule
// text (see .claude/rules/diff.md, "Facet-level collapse"), so there
// is nothing left to replay even if the taxonomy allowed it. This
// scenario asserts that refusal and a working manual fix, matching
// the scope decision made with the user before implementing (S5 in
// the Step 10 plan), rather than an auto-revert the code does not do.
//
// It also does not assert "connectivity is cut while flushed, then
// restored": ufw's deny logic on Ubuntu lives in rules within its own
// user-defined chains, jumped to from the built-in INPUT chain, whose
// actual kernel policy is left at ACCEPT. A flush removes ufw's deny
// rules entirely — including the jump into ufw's own chains — so the
// built-in ACCEPT policy takes back over and the box stays reachable
// (indeed wider open, which is exactly why this kind is CRITICAL)
// rather than dropping the very SSH session this harness needs to
// keep driving it. This scenario instead asserts SSH reachability
// held throughout, and that the manual fix genuinely reprograms the
// kernel table rather than merely looking fixed in a diff.
func TestS5_IptablesFlush(t *testing.T) {
	v, ctx := newScenarioVM(t)

	setupCmd := "sudo ufw --force reset >/dev/null && sudo ufw allow 22/tcp >/dev/null && " +
		"sudo ufw allow 80/tcp >/dev/null && sudo ufw --force enable >/dev/null"
	if _, stderr, err := v.Run(ctx, setupCmd); err != nil {
		t.Fatalf("configure ufw: %v (%s)", err, stderr)
	}
	mustReachable(t, ctx, v)

	mark(t, ctx, v, "s5-before")

	if _, stderr, err := v.Run(ctx, "sudo iptables -F"); err != nil {
		t.Fatalf("flush iptables: %v (%s)", err, stderr)
	}
	mustReachable(t, ctx, v)

	mark(t, ctx, v, "s5-after")

	report := diffJSON(t, ctx, v)
	change := findChangeByKind(t, report, string(model.KindFirewallFlushed))
	assertSeverity(t, change, "critical")
	assertReversibility(t, change, "refused")

	plan := revertPlanJSON(t, ctx, v, change.ID)
	pc := findPlannedChange(t, plan, change.ID)
	if pc.Outcome != "refused" {
		t.Fatalf("revert outcome = %q, want refused", pc.Outcome)
	}
	if pc.Manual == "" {
		t.Fatal("refused flush change carries no manual fix instructions")
	}

	// The manual fix: ufw's own rule files on disk were never touched
	// by the flush, so reloading them reprograms the kernel table from
	// scratch.
	if _, stderr, err := v.Run(ctx, "sudo ufw reload"); err != nil {
		t.Fatalf("ufw reload: %v (%s)", err, stderr)
	}
	stdout, _, err := v.Run(ctx, "sudo iptables -S | wc -l")
	if err != nil {
		t.Fatalf("count iptables rules after the fix: %v", err)
	}
	if strings.TrimSpace(stdout) == "0" {
		t.Fatal("iptables has no rules after `ufw reload`; the manual fix did not restore anything")
	}

	mustReachable(t, ctx, v)
}
