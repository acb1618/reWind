//go:build integration

package vm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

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
	//
	// `ufw reload` also restores ufw's *real* defaults — and ufw's
	// default-deny is not a rule, it is the INPUT chain's policy
	// (`-P INPUT DROP`; the generated `ufw-reject-input` chain is empty
	// out of the box). That policy is exactly the substitution the
	// setup above made in order to keep this harness able to drive the
	// guest at all, so the reload undoes it and takes SSH with it.
	// Confirmed across consecutive CI runs as a *permanent* state
	// rather than a slow one: the in-flight session died with EOF and
	// every fresh dial was reset for the whole window, whether that
	// window was 30 seconds or two minutes. Waiting longer was never
	// going to help, and neither was re-dialling sooner.
	//
	// So: capture the kernel table as ufw's own reload programmed it,
	// and only then hand the control channel back. Every assertion
	// below reads a capture taken before that hand-back, so what it
	// judges is ufw's work and never the harness's substitution.
	//
	// The hand-back is `ufw disable` followed by the two explicit
	// policy resets. Restoring the policy alone would be enough *if*
	// the INPUT policy is the only thing ufw's reload does to close
	// port 22 — which is what ufw's default-deny is — but that is an
	// inference about ufw's generated ruleset, and this scenario has
	// already burned several CI runs on inferences about it. Tearing
	// the ruleset down outright does not depend on being right about
	// which part of it blocked the port.
	//
	// The sequence must survive the SSH session that starts it ending
	// partway through, and `nohup ... &` alone does not do that: nohup
	// only blocks SIGHUP, but the session ends almost instantly here
	// (the whole point of `&` is to return immediately), and closing
	// an SSH session tears down its login scope -- systemd-logind
	// reaps every process still in that cgroup, nohup'd or not. That
	// is a different kill path than SIGHUP and nohup has no defence
	// against it. Confirmed against a real guest: `s5-reload.txt` was
	// written (the reload step ran) but `s5-status.txt`, three steps
	// later in the same script, was not -- the detached process was
	// killed mid-sequence, not merely slow.
	//
	// systemd-run instead launches the sequence as its own transient
	// unit under system.slice, entirely outside the login session's
	// scope, so it has nothing to do with whether or how the SSH
	// channel that requested it goes away. Steps stay separated by
	// `;` rather than `&&` so the hand-back still runs when the reload
	// fails -- otherwise a failing reload would leave a guest nobody
	// can ask why it failed.
	//
	// The last step is a sentinel, and it is what the harness waits
	// for. Reconnecting cannot serve as that signal: `systemd-run`
	// returns the instant the unit is queued, before it has run a
	// single command, and SSH is still perfectly healthy at that
	// moment -- so a reconnect succeeds immediately and proves only
	// that the guest was reachable, which it already was. Reading the
	// captures then races the unit that is still writing them, which
	// is exactly the failure seen in CI: `s5-reload.txt` present
	// (its redirect had been created) and `s5-status.txt`, two steps
	// later, not yet there.
	fixCmd := `sudo systemd-run --unit=s5-manual-fix --collect -- sh -c '` +
		`ufw reload > /tmp/s5-reload.txt 2>&1; ` +
		`iptables -S > /tmp/s5-v4.txt 2>&1; ` +
		`ip6tables -S > /tmp/s5-v6.txt 2>&1; ` +
		`ufw status verbose > /tmp/s5-status.txt 2>&1; ` +
		`ufw --force disable > /dev/null 2>&1; ` +
		`iptables -P INPUT ACCEPT; ip6tables -P INPUT ACCEPT; ` +
		`touch /tmp/s5-done` +
		`'`
	if _, stderr, err := v.Run(ctx, fixCmd); err != nil {
		t.Fatalf("start the manual fix: %v (%s)", err, stderr)
	}

	// Between the reload and the hand-back the guest drops the control
	// channel, so waiting for the sentinel means surviving that: an
	// exit status says the guest answered and the file is not there
	// yet, anything else says the channel is gone and has to be
	// rebuilt before the question can be asked again.
	waitForGuestFile(t, ctx, v, "/tmp/s5-done", 3*time.Minute)

	reload := readGuestFile(t, ctx, v, "/tmp/s5-reload.txt")
	status := readGuestFile(t, ctx, v, "/tmp/s5-status.txt")
	if n := countAppendedRules(readGuestFile(t, ctx, v, "/tmp/s5-v4.txt")); n == 0 {
		t.Fatalf("iptables has no rules after `ufw reload`; the manual fix did not restore anything\n"+
			"ufw reload said: %s\nufw status: %s", reload, status)
	}
	if n := countAppendedRules(readGuestFile(t, ctx, v, "/tmp/s5-v6.txt")); n == 0 {
		t.Fatalf("ip6tables has no rules after `ufw reload`; the manual fix did not restore the IPv6 side\n"+
			"ufw reload said: %s\nufw status: %s", reload, status)
	}

	// Reachable with ufw torn down, which is a statement about the
	// harness keeping hold of the guest rather than about the fix —
	// what the fix did is judged above, from the captures.
	mustReachable(t, ctx, v)
}

// waitForGuestFile polls the guest until path exists, rebuilding the
// SSH control channel whenever the guest stops answering — which is
// the normal course of events here, since the sequence being waited on
// reprograms the firewall the harness is talking through. A remote exit
// status is the guest answering "not yet" and never a reason to
// reconnect; every other error is the channel itself being gone.
//
// On timeout it dumps the guest's serial console, because by then the
// interesting question is what the guest was doing rather than which
// file was missing.
func waitForGuestFile(t *testing.T, ctx context.Context, v *VM, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last error
	// Reconnect leaves the VM with no client at all when it fails, so
	// the connected flag is what keeps the next iteration from running
	// a command through it. Asking again over a channel that is still
	// down is not merely useless, it is a nil dereference.
	connected := true
	for time.Now().Before(deadline) {
		if !connected {
			if err := v.Reconnect(ctx, 20*time.Second); err != nil {
				last = err
				time.Sleep(2 * time.Second)
				continue
			}
			connected = true
		}
		_, _, err := v.Run(ctx, "test -f "+shellQuote(path))
		if err == nil {
			return
		}
		last = err
		var exitErr *ssh.ExitError
		if !errors.As(err, &exitErr) {
			connected = false
			continue
		}
		time.Sleep(2 * time.Second)
	}
	detail := ""
	if serial, readErr := os.ReadFile(v.serialLog); readErr == nil {
		tail := string(serial)
		if len(tail) > 4000 {
			tail = tail[len(tail)-4000:]
		}
		detail = "\n--- guest serial console, last 4000 bytes ---\n" + tail
	}
	t.Fatalf("%s never appeared within %s; last error: %v%s", path, timeout, last, detail)
}

// readGuestFile returns the contents of a file the manual fix captured
// on the guest, failing the scenario if it cannot be read — an absent
// capture means the detached sequence did not get as far as writing
// it, which is a finding rather than an empty string.
func readGuestFile(t *testing.T, ctx context.Context, v *VM, path string) string {
	t.Helper()
	out, stderr, err := v.Run(ctx, "cat "+shellQuote(path))
	if err != nil {
		t.Fatalf("read %s from the guest: %v (%s)", path, err, stderr)
	}
	return out
}

// countAppendedRules counts the real rules in `iptables -S` output.
// A completely flushed table still prints its three `-P <chain>
// <policy>` lines, so counting every line would let "the manual fix
// restored something" hold true on a table where it restored nothing
// whatsoever.
func countAppendedRules(s string) int {
	n := 0
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "-A ") {
			n++
		}
	}
	return n
}
