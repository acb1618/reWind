//go:build integration

package vm

import (
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// TestS3_RootCronEntry is BUILD-PLAN-rewind.md Step 10's S3: add a
// root cron entry, detect, revert.
func TestS3_RootCronEntry(t *testing.T) {
	v, ctx := newScenarioVM(t)

	mark(t, ctx, v, "s3-before")

	addCron := `printf '%s\n' '* * * * * root /bin/true # rewind-s3-test' | sudo tee -a /etc/crontab >/dev/null`
	if _, stderr, err := v.Run(ctx, addCron); err != nil {
		t.Fatalf("append root cron entry: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s3-after")

	report := diffJSON(t, ctx, v)
	change := findChangeByKind(t, report, string(model.KindCronAdded))
	assertSeverity(t, change, "high") // the root-user escalator
	assertReversibility(t, change, "risky")

	result := revertApplyJSON(t, ctx, v, change.ID)
	cr := findChangeResult(t, result, change.ID)
	if cr.Status != "applied" {
		t.Fatalf("revert status = %q, want applied (err: %s)", cr.Status, cr.Err)
	}

	stdout, _, err := v.Run(ctx, "cat /etc/crontab")
	if err != nil {
		t.Fatalf("read /etc/crontab: %v", err)
	}
	if strings.Contains(stdout, "rewind-s3-test") {
		t.Fatalf("cron entry still present after revert: %s", stdout)
	}
	if _, _, err := v.Run(ctx, "systemctl is-active cron"); err != nil {
		t.Fatalf("cron is not active after revert: %v", err)
	}

	mustReachable(t, ctx, v)
}
