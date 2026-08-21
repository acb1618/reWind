// Package secretgate holds rewind's planted-secrets gate: an
// end-to-end proof that no secret value from a realistic config tree
// reaches any byte of a written store.
//
// It is a separate package with its own named CI job on purpose. The
// exit gate for this behaviour is not "a test exists somewhere in
// ./..." — it is that a contributor cannot quietly weaken it. See
// .claude/rules/secrets.md; removing this job requires a superseding
// ADR, not a pull request.
//
// Unlike every unit test in internal/collect, this package uses real
// disk. It has to: O_NOFOLLOW, O_NONBLOCK, symlink refusal, and FIFO
// refusal are properties of real syscalls and cannot be exercised
// through an in-memory fixture. That carve-out is recorded in
// .claude/rules/collectors.md.
package secretgate

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// plantedSecrets are the values that must never appear anywhere in a
// written store. Each carries the PLANTED sentinel so a partial or
// truncated leak is caught as readily as a whole one.
//
// Two families are represented deliberately. The long, high-entropy
// values exercise the entropy rule; the short, memorable ones
// exercise the key-name rule, which is the only thing standing
// between "POSTGRES_PASSWORD: hunter2" and the store.
var plantedSecrets = []string{
	// High-entropy: caught by the entropy rule regardless of key name.
	"PLANTEDaK3mZ9qX7vB2nL5tR8wY4cF6hJ1dG0sP",
	"PLANTEDuT4yE7rI2oP9aS5dF8gH3jK6lZ1xC4vB",
	"PLANTEDbN8mQ3wE6rT9yU2iO5pA7sD4fG1hJ0kL",
	// Low-entropy: only the key-name rule catches these.
	"PLANTEDhunter2",
	"PLANTEDtrustno1",
	"PLANTEDcompose1",
	"PLANTEDcifspass",
	"PLANTEDrepopass",
	"PLANTEDsudopass",
	"PLANTEDcronpass",
}

// mustSurvive are strings that must still be present in the store.
//
// These matter as much as the planted secrets. A gate that only
// checks for absence is satisfied by storing nothing at all, which is
// the classic way a security test rots into a no-op that passes
// forever while protecting nothing.
var mustSurvive = []string{
	"PasswordAuthentication yes",           // a policy switch, not a secret
	"AuthenticationMethods publickey",      // ditto, and high-severity signal
	"server_name app.example.com",          // ordinary config
	"ExecStart=/usr/bin/app",               // ordinary config
	"1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d", // an fstab UUID
	"repo.example.com/private",             // a third-party repo URL, minus its userinfo
}

// buildFixtureTree writes a realistic watched set carrying planted
// secrets in every shape the redactor is supposed to recognise, plus
// the hostile inputs threat A5 names.
func buildFixtureTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	write := func(rel, body string, mode os.FileMode) string {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), mode); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		return full
	}

	// Ordinary config carrying one credential each: these are stored
	// as content with the credential redacted.
	write("nginx/nginx.conf", "worker_processes auto;\nevents { worker_connections 1024; }\n", 0o644)
	write("nginx/sites-available/default",
		"server {\n  listen 80;\n  server_name app.example.com;\n"+
			"  proxy_set_header Authorization \"Bearer PLANTEDaK3mZ9qX7vB2nL5tR8wY4cF6hJ1dG0sP\";\n}\n", 0o644)
	write("ssh/sshd_config",
		"PermitRootLogin no\nPasswordAuthentication yes\nAuthenticationMethods publickey\n"+
			"HostKey /etc/ssh/ssh_host_ed25519_key\n", 0o644)
	write("systemd/app.service",
		"[Unit]\nDescription=App\n\n[Service]\nExecStart=/usr/bin/app\n"+
			"Environment=API_KEY=PLANTEDuT4yE7rI2oP9aS5dF8gH3jK6lZ1xC4vB\nRestart=always\n", 0o644)
	write("compose/docker-compose.yml",
		"services:\n  db:\n    image: postgres:16\n    environment:\n"+
			"      POSTGRES_USER: app\n      POSTGRES_PASSWORD: PLANTEDcompose1\n", 0o644)
	write("fstab",
		"UUID=1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d / ext4 defaults 0 1\n"+
			"//srv/share /mnt cifs username=app,password=PLANTEDcifspass,uid=1000 0 0\n", 0o644)
	write("apt/sources.list",
		"deb https://deb.debian.org/debian bookworm main\n"+
			"deb https://apt:PLANTEDrepopass@repo.example.com/private bookworm main\n", 0o644)
	write("sudoers.d/app",
		"app ALL=(ALL) NOPASSWD: /usr/bin/deploy\n"+
			"app ALL=(ALL) /usr/bin/mysql --password=PLANTEDsudopass\n", 0o644)
	write("cron.d/backup",
		"0 3 * * * root /usr/bin/backup --password=PLANTEDcronpass\n", 0o644)

	// Files that must be demoted whole, by name or by content.
	write("myapp/.env", "DB_PASSWORD=PLANTEDhunter2\nAPI_KEY=PLANTEDtrustno1\n", 0o600)
	write("myapp/id_rsa",
		"-----BEGIN OPENSSH PRIVATE KEY-----\n"+
			"PLANTEDbN8mQ3wE6rT9yU2iO5pA7sD4fG1hJ0kL\n"+
			"-----END OPENSSH PRIVATE KEY-----\n", 0o600)
	write("myapp/app.credentials", "token=PLANTEDhunter2\n", 0o600)
	write("myapp/secrets.yaml", "db_password: PLANTEDtrustno1\n", 0o600)

	// Binary content, which cannot be scanned line by line.
	write("blobs/binary.conf", "config\x00\x01\x02PLANTEDhunter2\x03\x04", 0o644)

	// Oversized: recorded as metadata only, never read.
	big := make([]byte, 2<<20)
	for i := range big {
		big[i] = 'a'
	}
	copy(big[1024:], []byte("PLANTEDhunter2"))
	write("blobs/huge.conf", string(big), 0o644)

	// Unreadable: an item is still recorded from its metadata.
	write("locked/secret.conf", "token=PLANTEDhunter2\n", 0o000)

	// A filename carrying a terminal escape sequence.
	write("nginx/esc\x1b[2Kape.conf", "listen 8081;\n", 0o644)

	// A symlink pointing out of the allowlist: recorded as a link,
	// never followed. This is threat A5's allowlist escape.
	outside := write("outside/id_rsa_target", "PLANTEDhunter2\n", 0o600)
	if err := os.Symlink(outside, filepath.Join(root, "nginx", "escape.conf")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// A FIFO where a config is expected: opening it without
	// O_NONBLOCK would block the collector forever.
	if runtime.GOOS != "windows" {
		if err := syscall.Mkfifo(filepath.Join(root, "nginx", "pipe.conf"), 0o644); err != nil {
			t.Logf("mkfifo unavailable on this platform, skipping that case: %v", err)
		}
	}

	return root
}

// TestFixturesStillContainPlantedSecrets is the anti-tamper check.
//
// The likeliest way this gate gets quietly disabled is not deleting
// the job — it is neutering the fixtures until there is nothing left
// to find. This test fails if that happens.
func TestFixturesStillContainPlantedSecrets(t *testing.T) {
	root := buildFixtureTree(t)

	found := map[string]bool{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || !info.Mode().IsRegular() {
			return nil //nolint:nilerr // an unreadable fixture is checked by the walk's own accounting below
		}
		b, readErr := os.ReadFile(path) //nolint:gosec // G304: path comes from walking this test's own temp dir
		if readErr != nil {
			return nil
		}
		for _, s := range plantedSecrets {
			if containsString(b, s) {
				found[s] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	// The 0000-mode file is unreadable even to the walk, so its
	// secret is not required to be found here.
	const minimumPlanted = 9
	if len(found) < minimumPlanted {
		t.Fatalf("only %d of %d planted secrets are present in the fixture tree (want at least %d); "+
			"the fixtures have been weakened and this gate no longer proves anything",
			len(found), len(plantedSecrets), minimumPlanted)
	}
}

func containsString(haystack []byte, needle string) bool {
	return len(needle) > 0 && indexOf(haystack, needle) >= 0
}

func indexOf(haystack []byte, needle string) int {
	n := len(needle)
	for i := 0; i+n <= len(haystack); i++ {
		if string(haystack[i:i+n]) == needle {
			return i
		}
	}
	return -1
}
