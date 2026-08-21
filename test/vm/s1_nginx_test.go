//go:build integration

package vm

import (
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// TestS1_NginxServerNameChange is BUILD-PLAN-rewind.md Step 10's S1:
// install nginx, change a server_name, revert. It is the baseline
// detect + revert + reload path every later scenario builds on top
// of. nginx is already installed on the base image (see
// cloudinit/user-data.base.yaml.tmpl); this scenario is the one that
// actually starts it.
func TestS1_NginxServerNameChange(t *testing.T) {
	v, ctx := newScenarioVM(t)

	const nginxConf = "/etc/nginx/sites-available/default"
	original := "server {\n    listen 80 default_server;\n    server_name original.example.com;\n}\n"
	mutated := "server {\n    listen 80 default_server;\n    server_name mutated.example.com;\n}\n"

	writeRemoteFile(t, ctx, v, nginxConf, original)
	if _, stderr, err := v.Run(ctx, "sudo nginx -t && sudo systemctl restart nginx"); err != nil {
		t.Fatalf("start nginx with the original config: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s1-before")

	writeRemoteFile(t, ctx, v, nginxConf, mutated)
	if _, stderr, err := v.Run(ctx, "sudo nginx -t && sudo systemctl reload nginx"); err != nil {
		t.Fatalf("reload nginx with the mutated config: %v (%s)", err, stderr)
	}

	mark(t, ctx, v, "s1-after")

	report := diffJSON(t, ctx, v)
	change := findChangeByKind(t, report, string(model.KindConfigModified))
	if !strings.Contains(change.Subject, "sites-available/default") {
		t.Fatalf("change subject = %q, want it to name the mutated nginx config", change.Subject)
	}
	assertSeverity(t, change, "medium")
	assertReversibility(t, change, "safe")

	result := revertApplyJSON(t, ctx, v, change.ID)
	cr := findChangeResult(t, result, change.ID)
	if cr.Status != "applied" {
		t.Fatalf("revert status = %q, want applied (err: %s)", cr.Status, cr.Err)
	}

	stdout, _, err := v.Run(ctx, "cat "+nginxConf)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if !strings.Contains(stdout, "original.example.com") || strings.Contains(stdout, "mutated.example.com") {
		t.Fatalf("restored config = %q, want the original server_name back", stdout)
	}
	if _, _, err := v.Run(ctx, "systemctl is-active nginx"); err != nil {
		t.Fatalf("nginx is not active after revert: %v", err)
	}

	mustReachable(t, ctx, v)
}
