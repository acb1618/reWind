//go:build integration

package vm

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// plantedS8Secrets are values this scenario plants across watched
// paths on a real VM's real /var/lib/rewind store.
var plantedS8Secrets = []string{
	"PLANTEDaK3mZ9qX7vB2nL5tR8wY4cF6hJ1dG0sP",
	"PLANTEDhunter2",
}

// TestS8_PlantedSecretsNeverReachTheStore is BUILD-PLAN-rewind.md
// Step 10's S8: plant fake secrets across the tree, assert zero
// leakage into the store.
func TestS8_PlantedSecretsNeverReachTheStore(t *testing.T) {
	v, ctx := newScenarioVM(t)

	// /etc/rewind/app is not in DefaultWatchPaths, so it needs an
	// explicit configs.watch entry — otherwise this scenario would
	// prove nothing about the .env fixture, since it would never be
	// collected in the first place.
	cfgToml := "[configs]\nwatch = [\"/etc/rewind/app/**\"]\n"
	writeRemoteFile(t, ctx, v, "/etc/rewind/config.toml", cfgToml)

	nginxSecret := "server {\n  server_name app.example.com;\n" +
		"  proxy_set_header Authorization \"Bearer PLANTEDaK3mZ9qX7vB2nL5tR8wY4cF6hJ1dG0sP\";\n}\n"
	// Not named *secret* (confirmed on a real guest to matter): F1 in
	// internal/redact/classify.go demotes a file to metadata on its
	// name alone, before a single byte is judged, so a fixture literally
	// called "s8-secret.conf" defeats its own negative control -- the
	// non-secret server_name line never gets a chance to be evaluated at
	// all, let alone stored.
	writeRemoteFile(t, ctx, v, "/etc/nginx/sites-available/s8-app.conf", nginxSecret)

	if _, stderr, err := v.Run(ctx, "sudo mkdir -p /etc/rewind/app"); err != nil {
		t.Fatalf("mkdir /etc/rewind/app: %v (%s)", err, stderr)
	}
	writeRemoteFile(t, ctx, v, "/etc/rewind/app/.env", "DB_PASSWORD=PLANTEDhunter2\n")

	mark(t, ctx, v, "s8")

	// First: doctor's own live output on the box — the surface an
	// operator actually reads before trusting rewind with anything.
	stdout, _, err := v.Run(ctx, "sudo rewind doctor --show-redactions --json")
	if err != nil {
		t.Fatalf("rewind doctor --show-redactions: %v", err)
	}
	for _, secret := range plantedS8Secrets {
		if strings.Contains(stdout, secret) {
			t.Errorf("doctor printed planted secret %q", secret)
		}
	}

	// Second: pull the whole store off the VM and scan every surface —
	// git objects, every SQLite value, raw files — the same technique
	// test/secretgate uses against a store it builds in-process (see
	// secrets_scan.go's doc comment for why this is a standalone
	// reimplementation rather than an import of that package).
	pullDir := t.TempDir()
	if err := v.CopyFrom(ctx, "/var/lib/rewind", pullDir); err != nil {
		t.Fatalf("pull store off the guest: %v", err)
	}
	pulledPath := filepath.Join(pullDir, "rewind")

	for _, secret := range plantedS8Secrets {
		hits, err := scanStoreForValue(pulledPath, secret)
		if err != nil {
			t.Fatalf("scan pulled store for %q: %v", secret, err)
		}
		if len(hits) > 0 {
			t.Errorf("planted secret %q leaked into: %v", secret, hits)
		}
	}

	// Negative control: prove the scan isn't satisfiable by an empty
	// store — ordinary, non-secret content really was stored.
	nonSecretHits, err := scanStoreForValue(pulledPath, "app.example.com")
	if err != nil {
		t.Fatalf("scan pulled store for non-secret content: %v", err)
	}
	if len(nonSecretHits) == 0 {
		// Pull the per-file storage/reason `doctor --show-redactions`
		// already printed above, instead of guessing why: the fixture
		// has both a secret-bearing line and an unrelated server_name
		// line in the same file, so this says whether it was demoted
		// whole (and why) rather than partially redacted as designed.
		var rr struct {
			Files []struct {
				Path    string `json:"path"`
				Storage string `json:"storage"`
				Reason  string `json:"reason,omitempty"`
			} `json:"files"`
		}
		detail := stdout
		if err := json.Unmarshal([]byte(stdout), &rr); err == nil {
			for _, f := range rr.Files {
				if strings.Contains(f.Path, "s8-app.conf") {
					detail = f.Path + ": storage=" + f.Storage + " reason=" + f.Reason
				}
			}
		}
		t.Errorf(`"app.example.com" is not in the store; the gate would be satisfiable by storing nothing (doctor: %s)`, detail)
	}

	mustReachable(t, ctx, v)
}
