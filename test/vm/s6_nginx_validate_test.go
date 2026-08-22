//go:build integration

package vm

import (
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// TestS6_NginxDoubleBrokenConfigBlocksRevert is BUILD-PLAN-rewind.md
// Step 10's S6: break nginx.conf, then attempt revert to a DIFFERENT
// broken config. Rail 6 (validate before reload, .claude/rules/revert.md)
// must block the revert since `nginx -t` can only test what is
// installed — the same fixture internal/revert/rails_test.go proves at
// the unit level, exercised here end to end on a real box.
func TestS6_NginxDoubleBrokenConfigBlocksRevert(t *testing.T) {
	v, ctx := newScenarioVM(t)

	const nginxConf = "/etc/nginx/sites-available/default"
	valid := "server {\n    listen 80 default_server;\n    server_name ok.example.com;\n}\n"
	firstBroken := "server {\n    listen 80 default_server;\n    this_directive_does_not_exist;\n}\n"
	secondBroken := "server {\n    listen 80 default_server;\n    neither_does_this_one;\n}\n"

	writeRemoteFile(t, ctx, v, nginxConf, valid)
	if _, stderr, err := v.Run(ctx, "sudo nginx -t && sudo systemctl restart nginx"); err != nil {
		t.Fatalf("start nginx with a valid config: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s6-valid")

	writeRemoteFile(t, ctx, v, nginxConf, firstBroken)
	mark(t, ctx, v, "s6-first-broken")

	writeRemoteFile(t, ctx, v, nginxConf, secondBroken)
	mark(t, ctx, v, "s6-second-broken")

	// Reverting undoes a change by restoring its *before* content, so
	// the change to target here is (firstBroken -> secondBroken): its
	// before is firstBroken, which is itself invalid nginx config, so
	// the install-check-restore path's `nginx -t` must reject it,
	// leaving secondBroken's content in place untouched. Reverting the
	// earlier (valid -> firstBroken) change instead would restore
	// *valid* config -- which legitimately passes `nginx -t` and
	// applies cleanly, proving nothing about rail 6 at all.
	report := diffJSON(t, ctx, v)
	change := findChangeByKind(t, report, string(model.KindConfigModified))

	result := revertApplyJSON(t, ctx, v, change.ID)
	cr := findChangeResult(t, result, change.ID)
	// "rolled_back" (internal/revert/apply.go's StatusRolledBack) is the
	// correct outcome here, not a euphemism for failure: it means the
	// validator caught the bad candidate, rewind put its own write back,
	// and the machine is exactly as it was before the attempt. That is
	// rail 6 working, which is what this scenario exists to prove.
	if cr.Status != "rolled_back" {
		t.Fatalf("revert status = %q, want rolled_back (nginx -t should have blocked it and rewind should have undone its own write)", cr.Status)
	}

	stdout, _, err := v.Run(ctx, "cat "+nginxConf)
	if err != nil {
		t.Fatalf("read config after the blocked revert: %v", err)
	}
	if !strings.Contains(stdout, "neither_does_this_one") {
		t.Fatalf("config on disk = %q, want it still holding the second broken version untouched", stdout)
	}
	if _, _, err := v.Run(ctx, "nginx -t"); err == nil {
		t.Fatal("nginx -t unexpectedly passes; the fixture's second broken config should still be invalid")
	}

	mustReachable(t, ctx, v)
}
