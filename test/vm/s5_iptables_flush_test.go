//go:build integration

package vm

import (
	"fmt"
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
// restored": that would be true on Ubuntu's real ufw default, which is
// exactly the opposite of what earlier reasoning here assumed.
// `ufw enable`'s "default incoming policy" (DROP, out of the box) is
// literally the kernel's INPUT chain *policy* -- that is what "default
// policy" means in netfilter terms -- and `iptables -F` flushes rules,
// never chain policy. Confirmed against a real guest: flushing under
// ufw's real default locks the box out, including the SSH session this
// harness is using to drive it, not the other way round. Since this
// harness has no way to drive a guest once that happens, the setup
// below explicitly forces the INPUT policy to ACCEPT so the scenario
// this kind exists to prove -- a flush opens the box wide, CRITICAL,
// rather than merely looking like a config change -- is the one
// actually exercised. This is a deliberate substitution, the same
// pattern S2 uses for a bare process instead of a container: real, not
// mocked, just not what a fresh `ufw enable` leaves you with.
func TestS5_IptablesFlush(t *testing.T) {
	v, ctx := newScenarioVM(t)

	setupCmd := "sudo ufw --force reset >/dev/null && sudo ufw allow 22/tcp >/dev/null && " +
		"sudo ufw allow 80/tcp >/dev/null && sudo ufw --force enable >/dev/null && " +
		"sudo iptables -P INPUT ACCEPT"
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
	hasFlush := false
	for _, c := range report.Changes {
		if c.Kind == string(model.KindFirewallFlushed) {
			hasFlush = true
			break
		}
	}
	if !hasFlush {
		// A previous run reported 66 removals plus ~10 add/remove pairs
		// instead of one collapsed flush -- collapse
		// (internal/diff/firewall.go) requires afterRules == 0, so the
		// engine believes something survived `iptables -F`. But a live
		// `nft list ruleset`/`iptables -S` taken right here, in that
		// same run, showed every ufw chain genuinely empty (-N only, no
		// -A rules at all) -- so whatever the differ saw does not match
		// live kernel state at the same point, and the add/remove pairs
		// are the more informative lead now. Print the changes
		// themselves (subject/before/after), already in hand from the
		// report, rather than dump kernel state a second time.
		var detail strings.Builder
		for _, c := range report.Changes {
			fmt.Fprintf(&detail, "\n  #%d %s subject=%q before=%v after=%v",
				c.ID, c.Kind, c.Subject, c.Before, c.After)
		}
		t.Fatalf("no firewall.flushed change; got %d changes:%s", len(report.Changes), detail.String())
	}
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
