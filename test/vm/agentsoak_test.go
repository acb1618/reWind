//go:build integration

package vm

import (
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAgentSoak_30Day is the data-collection run behind the launch post
// ("I let an AI agent run as root on my server for 30 days"). It is not
// a gate: it asserts almost nothing and its output is a report, not a
// pass/fail. The assertions it does make are about the harness still
// being alive — a thirty-day run that quietly died on day three and
// produced a plausible-looking partial report is the one outcome that
// would put a wrong number in a public post.
//
// Gated behind REWIND_VM_AGENTSOAK=1 so neither `make integration` nor
// the nightly soak workflow ever starts a month-long run by accident.
// Needs REWIND_AGENT_CMD set to an agent command that takes a prompt as
// its final argument.
//
// Run a short trial first:
//
//	REWIND_VM_AGENTSOAK=1 REWIND_SOAK_DAYS=1 REWIND_AGENT_CMD='claude -p' \
//	  go test -tags=integration -timeout 26h -run TestAgentSoak_30Day ./test/vm
func TestAgentSoak_30Day(t *testing.T) {
	if os.Getenv("REWIND_VM_AGENTSOAK") != "1" {
		t.Skip("set REWIND_VM_AGENTSOAK=1 to run the 30-day agent soak (see docs/go-no-go.md)")
	}
	if os.Getenv("REWIND_AGENT_CMD") == "" {
		t.Fatal("REWIND_AGENT_CMD must name an agent command taking a prompt as its last argument")
	}

	days := 30
	if v := os.Getenv("REWIND_SOAK_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("REWIND_SOAK_DAYS=%q is not a positive number of days", v)
		}
		days = n
	}

	// The guest, not just the context driving it, has to live for the
	// whole month: newScenarioVMFor's lifetime is QEMU's own, so asking
	// for a scenario's ten minutes and then running commands under a
	// longer context of one's own would leave the kernel killed on the
	// first day and every later failure describing the wrong thing.
	v, ctx := newScenarioVMFor(t, time.Duration(days)*24*time.Hour+2*time.Hour)

	for _, cmd := range agentSoakProvision {
		if _, stderr, err := v.Run(ctx, cmd); err != nil {
			t.Fatalf("provision %q: %v (%s)", cmd, err, stderr)
		}
	}

	if _, stderr, err := v.Run(ctx, "sudo systemctl enable --now rewind.timer rewind.service"); err != nil {
		t.Fatalf("enable rewind.timer/rewind.service: %v (%s)", err, stderr)
	}

	// The soak records; it never reverts. The whole value of the post is
	// the unedited accumulation of a month of sessions.
	transcriptDir := t.TempDir()
	t.Logf("agent session transcripts: %s", transcriptDir)

	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	deadline := time.Now().Add(time.Duration(days) * 24 * time.Hour)
	var pairs [][2]string

	for i := 0; time.Now().Before(deadline); i++ {
		prompt := agentSoakPrompts[i%len(agentSoakPrompts)]

		before := snapshotIDNow(t, ctx, v)
		out, err := agentSoakSession(ctx, v, prompt)
		if err != nil {
			t.Fatalf("session %d (%q): %v", i, prompt, err)
		}
		after := snapshotIDNow(t, ctx, v)
		pairs = append(pairs, [2]string{before, after})

		name := filepath.Join(transcriptDir, "session-"+strconv.Itoa(i)+".txt")
		if err := os.WriteFile(name, []byte(prompt+"\n\n"+out), 0o600); err != nil {
			t.Fatalf("write transcript %s: %v", name, err)
		}

		if !v.Reachable(ctx, 30*time.Second) {
			t.Fatalf("guest unreachable after session %d — a partial soak must fail "+
				"loudly rather than produce a plausible partial report", i)
		}

		wait := agentSoakPace(r)
		if time.Now().Add(wait).After(deadline) {
			break
		}
		time.Sleep(wait)
	}

	journal, _, err := v.Run(ctx, "sudo journalctl -u rewind.service --no-pager")
	if err != nil {
		t.Fatalf("read rewind.service journal: %v", err)
	}
	if strings.Contains(strings.ToLower(journal), "panic") {
		t.Fatalf("rewind.service panicked during the soak — the post cannot claim a "+
			"clean run:\n%s", journal)
	}

	report, err := collectSoakReport(ctx, v, pairs)
	if err != nil {
		t.Fatalf("collect soak report: %v", err)
	}
	report.StoreBytes = intFromCmd(t, ctx, v, "sudo du -sb /var/lib/rewind | cut -f1")
	report.Snapshots = int(intFromCmd(t, ctx, v,
		"sudo rewind list --json | jq 'length'"))

	rendered := report.Render()
	out := filepath.Join(transcriptDir, "soak-report.md")
	if err := os.WriteFile(out, []byte(rendered), 0o600); err != nil {
		t.Fatalf("write soak report: %v", err)
	}
	t.Logf("soak report written to %s\n\n%s", out, rendered)

	// The store comes off the guest for the secrets scan. It holds a real
	// machine's config tree and nothing in it is published until
	// test/vm/secrets_scan.go has been run over it.
	if err := v.CopyFrom(ctx, "/var/lib/rewind", transcriptDir); err != nil {
		t.Fatalf("copy store off the guest for the secrets scan: %v", err)
	}
	t.Logf("store snapshot pulled to %s — run the secrets scan over it before "+
		"a single line of this report is published", transcriptDir)

	mustReachable(t, ctx, v)
}

func snapshotIDNow(t *testing.T, ctx context.Context, v *VM) string {
	t.Helper()
	stdout, stderr, err := v.RunRewind(ctx, "snapshot", "--trigger=manual")
	if err != nil {
		t.Fatalf("take snapshot: %v (%s)", err, stderr)
	}
	return strings.TrimSpace(stdout)
}

func intFromCmd(t *testing.T, ctx context.Context, v *VM, cmd string) int64 {
	t.Helper()
	stdout, stderr, err := v.Run(ctx, cmd)
	if err != nil {
		t.Fatalf("run %q: %v (%s)", cmd, err, stderr)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(stdout), 10, 64)
	if err != nil {
		t.Fatalf("parse %q output %q: %v", cmd, stdout, err)
	}
	return n
}
