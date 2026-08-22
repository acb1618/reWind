//go:build integration

package vm

import (
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
)

// TestS7_SSHDLockoutGuardRollsBack is BUILD-PLAN-rewind.md Step 10's
// S7: change sshd_config to PermitRootLogin no, revert without
// confirming, and assert the confirm-window timer rolls it back and
// SSH still works.
//
// It uses config.MinConfirmWindow (10s) rather than the real 60s
// default so ten scenarios across two Ubuntu versions do not spend
// several minutes waiting out timers — it is the shortest window the
// codebase itself allows (config.Load refuses anything shorter), not
// an arbitrary shortcut. The "SSH still works" assertion dials as the
// harness's own non-root account, so it proves the box's general SSH
// reachability survived the whole apply/rollback cycle; it does not
// specifically probe root-login capability (which cloud images
// disable by other means regardless). The content-restoration check
// below is what actually proves PermitRootLogin's rollback happened.
func TestS7_SSHDLockoutGuardRollsBack(t *testing.T) {
	v, ctx := newScenarioVM(t)

	cfgToml := "[revert]\nconfirm_window = \"" + config.MinConfirmWindow.String() + "\"\n"
	writeRemoteFile(t, ctx, v, "/etc/rewind/config.toml", cfgToml)

	original, _, err := v.Run(ctx, "cat /etc/ssh/sshd_config")
	if err != nil {
		t.Fatalf("read original sshd_config: %v", err)
	}

	mark(t, ctx, v, "s7-before")

	mutateCmd := "printf '\\nPermitRootLogin no\\n' | sudo tee -a /etc/ssh/sshd_config >/dev/null && " +
		"sudo sshd -t && sudo systemctl reload ssh"
	if _, stderr, err := v.Run(ctx, mutateCmd); err != nil {
		t.Fatalf("mutate sshd_config: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s7-after")

	report := diffJSON(t, ctx, v)
	change := findChangeByKind(t, report, string(model.KindConfigModified))
	if !strings.Contains(change.Subject, "sshd_config") {
		t.Fatalf("change subject = %q, want it to name sshd_config", change.Subject)
	}

	result := revertApplyJSON(t, ctx, v, change.ID)
	if result.Pending == nil {
		t.Fatalf("revert result carries no pending confirmation window; the SSH lockout "+
			"guard should have armed one. result.Error=%q changes=%+v",
			result.Error, result.Changes)
	}
	token := result.Pending.Token
	if token == "" {
		t.Fatal("pending window has no token")
	}

	journalPath := "/var/lib/rewind/pending/" + token + ".json"
	if _, _, err := v.Run(ctx, "sudo test -f "+journalPath); err != nil {
		t.Fatalf("pending journal %s does not exist: %v", journalPath, err)
	}
	modeOut, _, err := v.Run(ctx, "sudo stat -c '%a' "+journalPath)
	if err != nil {
		t.Fatalf("stat pending journal: %v", err)
	}
	if strings.TrimSpace(modeOut) != "600" {
		t.Fatalf("pending journal mode = %s, want 600", strings.TrimSpace(modeOut))
	}

	// Deliberately do NOT run `rewind confirm`. Wait out the window
	// plus slack for the armed systemd timer to run
	// `rewind rollback --pending <token>`.
	time.Sleep(config.MinConfirmWindow + 10*time.Second)

	restored, _, err := v.Run(ctx, "cat /etc/ssh/sshd_config")
	if err != nil {
		t.Fatalf("read sshd_config after the rollback window: %v", err)
	}
	if restored != original {
		t.Fatal("sshd_config was not rolled back to its original content")
	}
	if strings.Contains(restored, "PermitRootLogin no") {
		t.Fatal("sshd_config still carries the mutation after the confirm window closed")
	}

	mustReachable(t, ctx, v)
}
