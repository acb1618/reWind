//go:build integration

package vm

import (
	"encoding/json"
	"strconv"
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

	// Confirmed on a real guest: this scenario is not about sshd_config's
	// stock content, and the stock file isn't safe to use here. Its
	// prose comments trip internal/redact's classifier -- e.g. a
	// sentence mentioning "PasswordAuthentication." gets tokenized with
	// the trailing period attached, so the nonSecretKeys exemption
	// (line.go, an exact-string match) misses it and it falls through
	// to a sensitive-fragment match meant for real assignments, leaving
	// redacted_lines != 0 and the whole change REFUSED before rail 7
	// ever gets a chance to run. That's a real internal/redact
	// punctuation-stripping gap, flagged separately rather than patched
	// here under CI-unblocking pressure -- it's the security boundary
	// .claude/rules/secrets.md gates hardest. This scenario just needs
	// a clean, comment-free, known-safe file, the same substitution S1
	// and S6 already make for nginx.
	clean := "Include /etc/ssh/sshd_config.d/*.conf\n" +
		"PermitRootLogin prohibit-password\n" +
		"PubkeyAuthentication yes\n" +
		"UsePAM yes\n" +
		"X11Forwarding yes\n" +
		"PrintMotd no\n" +
		"AcceptEnv LANG LC_*\n" +
		"Subsystem sftp /usr/lib/openssh/sftp-server\n"
	writeRemoteFile(t, ctx, v, "/etc/ssh/sshd_config", clean)
	if _, stderr, err := v.Run(ctx, "sudo sshd -t && sudo systemctl reload ssh"); err != nil {
		t.Fatalf("install the clean sshd_config: %v (%s)", err, stderr)
	}
	mustReachable(t, ctx, v)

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
		// A previous run showed this refused outright ("rewind does not
		// undo this kind of change automatically") rather than merely
		// unguarded -- KindConfigModified carries
		// redactedContentDemotions (internal/model/kinds.go), so a
		// REFUSED outcome here means sshd_config's *own stock content*,
		// not the PermitRootLogin line this scenario added, tripped a
		// redaction rule and left redacted_lines != 0 or storage !=
		// content on the item. Ask doctor which, rather than guessing
		// again at what in a stock sshd_config might read as a secret.
		redactOut, _, _ := v.Run(ctx, "sudo rewind doctor --show-redactions --json")
		detail := redactOut
		var rr struct {
			Files []struct {
				Path          string   `json:"path"`
				Storage       string   `json:"storage"`
				Reason        string   `json:"reason,omitempty"`
				RedactedLines int      `json:"redacted_lines"`
				SecretKeys    []string `json:"secret_keys,omitempty"`
			} `json:"files"`
		}
		if err := json.Unmarshal([]byte(redactOut), &rr); err == nil {
			// "sshd_config" as a substring also matches every file
			// under sshd_config.d/ -- print every match rather than
			// overwriting into one, so a companion file with nothing
			// wrong can't hide the actual file's entry (as it did on a
			// prior run: the .d file printed clean while the real
			// /etc/ssh/sshd_config entry, which is the one that
			// matters, was silently discarded by the overwrite).
			var lines []string
			for _, f := range rr.Files {
				if strings.Contains(f.Path, "sshd_config") {
					lines = append(lines, f.Path+": storage="+f.Storage+" reason="+f.Reason+
						" redacted_lines="+strconv.Itoa(f.RedactedLines)+
						" secret_keys="+strings.Join(f.SecretKeys, ","))
				}
			}
			if len(lines) > 0 {
				detail = strings.Join(lines, " | ")
			}
		}
		t.Fatalf("revert result carries no pending confirmation window; the SSH lockout "+
			"guard should have armed one. result.Error=%q changes=%+v doctor=%s",
			result.Error, result.Changes, detail)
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

	// Deliberately do NOT run `rewind confirm`. Wait out the window for
	// the armed systemd timer to run `rewind rollback --pending <token>`,
	// polling rather than a single fixed sleep: this is the first time
	// this check has actually been reached (every earlier run failed
	// before getting here), and a nested-KVM CI runner's systemd timer
	// firing a little later than config.MinConfirmWindow's bare 10s
	// floor plus 10s of slack should not read as rewind's own bug.
	restored := ""
	deadline := time.Now().Add(config.MinConfirmWindow + time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		out, _, err := v.Run(ctx, "cat /etc/ssh/sshd_config")
		if err != nil {
			t.Fatalf("read sshd_config while waiting for rollback: %v", err)
		}
		restored = out
		if restored == original {
			break
		}
	}
	if restored != original {
		timerStatus, _, _ := v.Run(ctx, "systemctl list-timers --all --no-pager")
		journalOut, _, _ := v.Run(ctx, "sudo test -f "+journalPath+" && echo present || echo gone")
		t.Fatalf("sshd_config was not rolled back to its original content within %s. "+
			"pending journal: %s\ntimers:\n%s",
			config.MinConfirmWindow+time.Minute, strings.TrimSpace(journalOut), timerStatus)
	}
	if strings.Contains(restored, "PermitRootLogin no") {
		t.Fatal("sshd_config still carries the mutation after the confirm window closed")
	}

	mustReachable(t, ctx, v)
}
