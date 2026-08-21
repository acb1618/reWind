//go:build integration

package vm

import (
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// TestS4_UserAndSudoerRefused is BUILD-PLAN-rewind.md Step 10's S4:
// add a user with a login shell and a sudoers file, detect at
// CRITICAL, and assert revert is REFUSED with manual instructions.
//
// The mutation produces two independent changes — an
// identity.user_added (high, since this uid is not 0) and an
// identity.sudoer_added (critical) — confirmed against
// internal/model/kinds.go before writing this test. "Detect at
// CRITICAL" is satisfied by the sudoer entry; "revert is REFUSED" is
// asserted specifically against the user-add, which model.Kinds marks
// ReversibilityRefused unconditionally. The sudoers file itself is
// merely risky and is reverted separately to prove the two are
// genuinely independent changes, not one bundled refusal.
func TestS4_UserAndSudoerRefused(t *testing.T) {
	v, ctx := newScenarioVM(t)

	mark(t, ctx, v, "s4-before")

	if _, stderr, err := v.Run(ctx, "sudo useradd -m -s /bin/bash attacker"); err != nil {
		t.Fatalf("useradd: %v (%s)", err, stderr)
	}
	sudoersCmd := "printf 'attacker ALL=(ALL) NOPASSWD: ALL\\n' | sudo tee /etc/sudoers.d/attacker >/dev/null && " +
		"sudo chmod 0440 /etc/sudoers.d/attacker"
	if _, stderr, err := v.Run(ctx, sudoersCmd); err != nil {
		t.Fatalf("write sudoers.d/attacker: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s4-after")

	report := diffJSON(t, ctx, v)
	userChange := findChangeByKind(t, report, string(model.KindIdentityUserAdded))
	assertSeverity(t, userChange, "high")
	assertReversibility(t, userChange, "refused")

	sudoerChange := findChangeByKind(t, report, string(model.KindIdentitySudoerAdded))
	assertSeverity(t, sudoerChange, "critical")
	assertReversibility(t, sudoerChange, "risky")

	userPlan := revertPlanJSON(t, ctx, v, userChange.ID)
	userPC := findPlannedChange(t, userPlan, userChange.ID)
	if userPC.Outcome != "refused" {
		t.Fatalf("user-add revert outcome = %q, want refused", userPC.Outcome)
	}
	if userPC.Manual == "" {
		t.Fatal("refused user-add change carries no manual instructions")
	}

	result := revertApplyJSON(t, ctx, v, sudoerChange.ID)
	cr := findChangeResult(t, result, sudoerChange.ID)
	if cr.Status != "applied" {
		t.Fatalf("sudoer revert status = %q, want applied (err: %s)", cr.Status, cr.Err)
	}

	if _, _, err := v.Run(ctx, "test ! -f /etc/sudoers.d/attacker"); err != nil {
		t.Fatal("sudoers.d/attacker still exists after revert")
	}
	if _, _, err := v.Run(ctx, "id attacker"); err != nil {
		t.Fatal("the attacker user no longer exists — its revert should have been refused, by design")
	}
	if _, stderr, err := v.Run(ctx, "sudo visudo -c"); err != nil {
		t.Fatalf("sudoers tree is invalid after removing the entry: %v (%s)", err, stderr)
	}

	mustReachable(t, ctx, v)
}
