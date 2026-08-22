//go:build integration

package vm

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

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
		"sudo iptables -P INPUT ACCEPT && sudo ip6tables -P INPUT ACCEPT"
	if _, stderr, err := v.Run(ctx, setupCmd); err != nil {
		t.Fatalf("configure ufw: %v (%s)", err, stderr)
	}
	mustReachable(t, ctx, v)

	mark(t, ctx, v, "s5-before")

	// Confirmed on a real guest: `iptables -F` alone is not a flush at
	// all under a dual-stack ufw setup. It only clears nft's `ip filter`
	// table; `ip6 filter` -- ufw's complete, separate IPv6 chains --
	// comes back completely untouched. The differ was correctly
	// refusing to collapse this into firewall.flushed: rules genuinely
	// remained (every IPv6 one of them), so afterRules was never zero.
	// That was this scenario being incomplete, not a product bug.
	if _, stderr, err := v.Run(ctx, "sudo iptables -F && sudo ip6tables -F"); err != nil {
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
		// Should not happen now that both address families are flushed
		// (see the comment above `ip6tables -F`) -- kept as a real
		// diagnostic rather than a bare assertion in case it does.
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
	// Reprogramming both address families' worth of ufw's real ruleset
	// at once (this scenario now flushes and reloads both) briefly
	// disrupts the harness's own long-lived SSH session immediately
	// afterward: confirmed reproducing identically on two independent
	// VMs (different QEMU versions) at exactly this point, "ssh:
	// unexpected packet in response to channel open" -- one command
	// opening a new channel right as ufw reload's rule swap invalidates
	// conntrack state for the connection carrying it. A brand new
	// channel shortly after succeeds, so this is a one-time transient
	// condition to ride out, not a broken connection to give up on.
	stdout := runWithRetry(t, ctx, v, "sudo iptables -S | wc -l")
	if strings.TrimSpace(stdout) == "0" {
		t.Fatal("iptables has no rules after `ufw reload`; the manual fix did not restore anything")
	}
	stdout6 := runWithRetry(t, ctx, v, "sudo ip6tables -S | wc -l")
	if strings.TrimSpace(stdout6) == "0" {
		t.Fatal("ip6tables has no rules after `ufw reload`; the manual fix did not restore the IPv6 side")
	}

	mustReachable(t, ctx, v)
}

// runWithRetry runs cmd, retrying a few times on error. It exists for
// the one command right after `sudo ufw reload` in this file, which
// has reproduced a transient SSH channel-open failure immediately
// following that reload -- see the comment at its call site.
func runWithRetry(t *testing.T, ctx context.Context, v *VM, cmd string) string {
	t.Helper()
	var stdout, stderr string
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		stdout, stderr, err = v.Run(ctx, cmd)
		if err == nil {
			return stdout
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("run %q after retrying: %v (%s)", cmd, err, stderr)
	return ""
}
