package redact

import (
	"strings"
	"testing"
)

func TestClassifyName(t *testing.T) {
	tests := []struct {
		name     string
		basename string
		want     bool
	}{
		{"dotenv", ".env", true},
		{"dotenv suffixed", ".env.production", true},
		{"env suffix", "app.env", true},
		{"uppercase env", "APP.ENV", true},
		{"secret substring", "my-secrets.yaml", true},
		{"credential substring", "app.credentials", true},
		{"pem", "fullchain.pem", true},
		{"key extension", "server.key", true},
		{"id prefix", "id_rsa", true},
		{"id prefix ed25519", "id_ed25519", true},
		{"uppercase id prefix", "ID_RSA", true},
		{"keystore", "app.keystore", true},
		{"htpasswd", ".htpasswd", true},
		{"netrc", ".netrc", true},
		{"shadow", "shadow", true},
		{"rsa suffix", "host_rsa", true},

		{"certificate is public", "fullchain.crt", false},
		{"public key is public", "id_rsa.pub", false},
		{"nginx config", "nginx.conf", false},
		{"sshd config", "sshd_config", false},
		{"compose", "docker-compose.yml", false},
		{"hosts", "hosts", false},
		{"fstab", "fstab", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, got := ClassifyName(tt.basename)
			if got != tt.want {
				t.Fatalf("ClassifyName(%q) = %v, want %v", tt.basename, got, tt.want)
			}
			if got && reason != ReasonSecretName {
				t.Fatalf("ClassifyName(%q) reason = %q, want %q", tt.basename, reason, ReasonSecretName)
			}
		})
	}
}

// TestApply_LineRedaction covers the low-confidence line heuristic
// across every config dialect in the watched set. The negative cases
// matter as much as the positive ones: redacting a policy switch
// would destroy the signal rewind exists to report.
func TestApply_LineRedaction(t *testing.T) {
	tests := []struct {
		name string
		file string
		line string
		// secret, when non-empty, must not survive into the content.
		secret string
		// keep, when non-empty, must survive into the content.
		keep string
		// wantKey, when non-empty, must appear as a detected key.
		wantKey string
	}{
		{
			name: "env assignment", file: "app.conf",
			line: "DB_PASSWORD=hunter2sekrit", secret: "hunter2sekrit", wantKey: "DB_PASSWORD",
		},
		{
			name: "yaml mapping", file: "docker-compose.yml",
			line: "      POSTGRES_PASSWORD: hunter2sekrit", secret: "hunter2sekrit",
			keep: "POSTGRES_PASSWORD", wantKey: "POSTGRES_PASSWORD",
		},
		{
			name: "json pair", file: "daemon.json",
			line: `  "registry_token": "hunter2sekrit",`, secret: "hunter2sekrit", wantKey: "registry_token",
		},
		{
			name: "nginx directive in second position", file: "nginx.conf",
			line:   `  proxy_set_header Authorization "Bearer abcdefghijklmnop";`,
			secret: "abcdefghijklmnop", keep: "proxy_set_header", wantKey: "Authorization",
		},
		{
			name: "systemd nested environment", file: "app.service",
			line: "Environment=API_KEY=hunter2sekrit", secret: "hunter2sekrit",
			keep: "API_KEY", wantKey: "API_KEY",
		},
		{
			name: "fstab embedded option keeps its neighbours", file: "fstab",
			line:   "//srv/share /mnt cifs username=foo,password=hunter2sekrit,uid=1000 0 0",
			secret: "hunter2sekrit", keep: "uid=1000", wantKey: "password",
		},
		{
			name: "url userinfo in a non-assignment line", file: "sources.list",
			line:   "deb https://apt-user:hunter2sekrit@repo.example.com/private bookworm main",
			secret: "hunter2sekrit", keep: "repo.example.com/private", wantKey: "url_userinfo",
		},
		{
			name: "commented-out credential is still a credential", file: "app.conf",
			line: "# DB_PASSWORD=hunter2sekrit", secret: "hunter2sekrit", keep: "#",
		},
		{
			name: "trailing comment cannot restate the secret", file: "app.conf",
			line: "DB_PASSWORD=hunter2sekrit # was hunter2sekrit", secret: "hunter2sekrit",
		},

		// Negative cases: these must survive untouched.
		{
			name: "sshd password policy switch", file: "sshd_config",
			line: "PasswordAuthentication yes", keep: "PasswordAuthentication yes",
		},
		{
			name: "sshd authentication methods", file: "sshd_config",
			line: "AuthenticationMethods publickey,password", keep: "publickey,password",
		},
		{
			name: "host key is a path", file: "sshd_config",
			line: "HostKey /etc/ssh/ssh_host_ed25519_key", keep: "/etc/ssh/ssh_host_ed25519_key",
		},
		{
			name: "nginx certificate key path", file: "nginx.conf",
			line: "  ssl_certificate_key /etc/ssl/private/site.key;", keep: "/etc/ssl/private/site.key",
		},
		{
			name: "fstab credentials file reference", file: "fstab",
			line: "/dev/sda2 /home ext4 credentials=/etc/cifs-creds 0 2", keep: "/etc/cifs-creds",
		},
		{
			name: "placeholder is not a secret", file: "app.conf",
			line: "DB_PASSWORD=changeme", keep: "changeme",
		},
		{
			name: "variable reference is not a secret", file: "app.conf",
			line: "DB_PASSWORD=${DB_PASSWORD}", keep: "${DB_PASSWORD}",
		},
		{
			name: "short value is not a secret", file: "app.conf",
			line: "DB_PASSWORD=abc", keep: "abc",
		},
		{
			name: "fstab uuid survives", file: "fstab",
			line: "UUID=1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d / ext4 defaults 0 1",
			keep: "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
		},
		{
			name: "checksum under a checksum key survives", file: "app.conf",
			line: "SHA256SUM=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			keep: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name: "server name survives", file: "nginx.conf",
			line: "  server_name app.example.com;", keep: "app.example.com",
		},
		{
			// Reproduces a real false positive found on a stock Ubuntu
			// sshd_config: a comment sentence's first word carries a
			// trailing period from ending the previous sentence, so the
			// exact-string nonSecretKeys lookup on "passwordauthentication."
			// misses the entry for "passwordauthentication" and the loose
			// directive-form fallback reads the rest of the sentence as
			// this "key"'s value. The directive-form fallback is now
			// skipped for comment lines entirely (parseAssignments'
			// isComment parameter); this line's shape recreates the
			// wording that tripped it.
			name: "comment prose is not a directive, even with a sensitive-looking word", file: "sshd_config",
			line: "# PasswordAuthentication. Note, some vendors ship other defaults.",
			keep: "some vendors ship other defaults",
		},
		{
			// A second, independent way the same fallback misfired: a
			// bare word sharing a sensitive fragment ("auth" inside
			// "authentication") with no punctuation involved at all, so
			// this case is not fixed by punctuation-stripping alone --
			// only by not treating comment prose as a directive.
			name: "comment prose with a bare sensitive-fragment word survives", file: "sshd_config",
			line: "# authentication is handled entirely via public keys here",
			keep: "handled entirely via public keys",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Pad so a single-line fixture never trips the
			// tiny-credential rule, which is tested separately.
			content := []byte(tt.line + "\n# padding\n# padding\n# padding\nlisten 80;\nroot /var/www;\n")
			got := Apply(tt.file, content)

			if got.Disposition != StoreContent {
				t.Fatalf("Disposition = %v (reason %q), want content", got.Disposition, got.Reason)
			}
			out := string(got.Content)

			if tt.secret != "" && strings.Contains(out, tt.secret) {
				t.Errorf("secret %q survived into stored content:\n%s", tt.secret, out)
			}
			if tt.keep != "" && !strings.Contains(out, tt.keep) {
				t.Errorf("expected %q to survive, got:\n%s", tt.keep, out)
			}
			if tt.wantKey != "" && !hasSecretKey(got.Secrets, tt.wantKey) {
				t.Errorf("expected key %q among detected secrets, got %v", tt.wantKey, secretKeys(got.Secrets))
			}
			if tt.secret == "" && got.RedactedLines != 0 {
				t.Errorf("RedactedLines = %d, want 0 for a line that carries no secret:\n%s", got.RedactedLines, out)
			}
		})
	}
}

func TestApply_FileLevelDemotion(t *testing.T) {
	highEntropy := "Zx9KqL2mNpR7vT4wY8bC3dF6gH1jS5aE"

	tests := []struct {
		name       string
		file       string
		content    string
		wantReason Reason
	}{
		{
			name: "name rule beats everything", file: ".env",
			content: "GREETING=hello world\n", wantReason: ReasonSecretName,
		},
		{
			name: "pem private key whatever the name", file: "notes.txt",
			content:    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----\n",
			wantReason: ReasonPEMPrivateKey,
		},
		{
			name: "binary content", file: "blob.conf",
			content: "config\x00\x01\x02\x03binary", wantReason: ReasonBinary,
		},
		{
			name: "entropy density", file: "app.service",
			content:    "[Service]\nEnvironment=A=" + highEntropy + "\nEnvironment=B=" + highEntropy + "x\nEnvironment=C=" + highEntropy + "y\nExecStart=/usr/bin/app\nRestart=always\n",
			wantReason: ReasonEntropyDensity,
		},
		{
			name: "tiny credential drop", file: "app.conf",
			content: "TOKEN=" + highEntropy + "\n", wantReason: ReasonTinyCredential,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Apply(tt.file, []byte(tt.content))
			if got.Disposition != StoreMetadata {
				t.Fatalf("Disposition = %v, want metadata", got.Disposition)
			}
			if got.Reason != tt.wantReason {
				t.Fatalf("Reason = %q, want %q", got.Reason, tt.wantReason)
			}
			if got.Content != nil {
				t.Fatalf("a metadata-only file must carry no content, got %d bytes", len(got.Content))
			}
		})
	}
}

// TestApply_ResidualVerification is the invariant that matters most
// in this package: Apply re-reads its own output and refuses to hand
// back content that still carries recognisable credential material,
// whatever the line rules concluded.
func TestApply_ResidualVerification(t *testing.T) {
	// A PEM body with no BEGIN header and no assignment shape: the
	// line rules have nothing to grip, so only the residual pass and
	// the wrapped-base64 rule stand between this and the store.
	body := strings.Repeat("MIIEpAIBAAKCAQEAx7Vv9K3mQ2pL8sT1uY6wZ4aB5cD7eF9gH0iJ2kL4mN6oP8qR\n", 4)
	got := Apply("notes.conf", []byte("# key material follows\n"+body))

	if got.Disposition == StoreContent && hasResidualCredential(got.Content) {
		t.Fatalf("Apply returned content still carrying credential material:\n%s", got.Content)
	}
	if got.Disposition == StoreContent {
		for _, line := range strings.Split(string(got.Content), "\n") {
			if strings.Contains(line, "MIIEpAIBAAKCAQEA") {
				t.Fatalf("wrapped base64 block survived redaction: %q", line)
			}
		}
	}
}

// TestApply_IsIdempotent guards the property the store depends on: a
// file already carrying redaction markers must redact to itself, or
// two consecutive snapshots of an unchanged file would differ and
// dedup would never fire.
func TestApply_IsIdempotent(t *testing.T) {
	content := []byte("server_name example.com;\nDB_PASSWORD=hunter2sekrit\nlisten 80;\n# padding\n# padding\n")

	first := Apply("app.conf", content)
	if first.Disposition != StoreContent {
		t.Fatalf("Disposition = %v, want content", first.Disposition)
	}
	second := Apply("app.conf", first.Content)
	if second.Disposition != StoreContent {
		t.Fatalf("second pass Disposition = %v, want content", second.Disposition)
	}
	if string(second.Content) != string(first.Content) {
		t.Fatalf("Apply is not idempotent:\nfirst:\n%s\nsecond:\n%s", first.Content, second.Content)
	}
}

// TestApply_RepeatedKeyIsOneSecret pins the uniqueness rule that
// keeps a collector from emitting two items with the same ItemKey —
// which would fail facet validation and lose the whole snapshot.
func TestApply_RepeatedKeyIsOneSecret(t *testing.T) {
	content := []byte("PASSWORD=firstsecret\nPASSWORD=secondsecret\n# padding\n# padding\nlisten 80;\n")
	got := Apply("app.conf", content)

	var found int
	for _, s := range got.Secrets {
		if s.Key == "PASSWORD" {
			found++
			if s.Occurrences != 2 {
				t.Errorf("Occurrences = %d, want 2", s.Occurrences)
			}
		}
	}
	if found != 1 {
		t.Fatalf("got %d secrets named PASSWORD, want exactly 1", found)
	}

	// Changing either occurrence must move the hash.
	changed := Apply("app.conf", []byte("PASSWORD=firstsecret\nPASSWORD=thirdsecret\n# padding\n# padding\nlisten 80;\n"))
	if secretHash(got.Secrets, "PASSWORD") == secretHash(changed.Secrets, "PASSWORD") {
		t.Fatal("changing the second occurrence did not change the aggregate value hash")
	}
}

// TestApply_ValueHashTracksTheValue is the property the round-trip
// depends on: the hash follows the value and nothing else.
func TestApply_ValueHashTracksTheValue(t *testing.T) {
	base := "server_name example.com;\nPOSTGRES_PASSWORD: hunter2sekrit\nlisten 80;\n# padding\n# padding\n"
	changedValue := strings.Replace(base, "hunter2sekrit", "correcthorsebatterystaple", 1)
	changedOther := strings.Replace(base, "listen 80;", "listen 8080;", 1)

	v1 := Apply("compose.yml", []byte(base))
	v2 := Apply("compose.yml", []byte(changedValue))
	v3 := Apply("compose.yml", []byte(changedOther))

	if secretHash(v1.Secrets, "POSTGRES_PASSWORD") == secretHash(v2.Secrets, "POSTGRES_PASSWORD") {
		t.Error("changing the value did not change its hash")
	}
	if secretHash(v1.Secrets, "POSTGRES_PASSWORD") != secretHash(v3.Secrets, "POSTGRES_PASSWORD") {
		t.Error("changing an unrelated line changed the secret's hash")
	}
	for _, r := range []Result{v1, v2, v3} {
		if strings.Contains(string(r.Content), "hunter2sekrit") || strings.Contains(string(r.Content), "correcthorsebatterystaple") {
			t.Fatal("a secret value survived into stored content")
		}
	}
}

func TestApply_EmptyAndPlainFiles(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		content string
	}{
		{"empty file", "empty.conf", ""},
		{"hosts", "hosts", "127.0.0.1 localhost\n::1 ip6-localhost\n"},
		{"resolv.conf", "resolv.conf", "nameserver 1.1.1.1\nsearch example.com\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Apply(tt.file, []byte(tt.content))
			if got.Disposition != StoreContent {
				t.Fatalf("Disposition = %v (reason %q), want content", got.Disposition, got.Reason)
			}
			if string(got.Content) != tt.content {
				t.Fatalf("content was altered:\ngot:  %q\nwant: %q", got.Content, tt.content)
			}
			if got.RedactedLines != 0 {
				t.Fatalf("RedactedLines = %d, want 0", got.RedactedLines)
			}
		})
	}
}

func hasSecretKey(secrets []Secret, key string) bool {
	for _, s := range secrets {
		if s.Key == key {
			return true
		}
	}
	return false
}

func secretKeys(secrets []Secret) []string {
	out := make([]string, 0, len(secrets))
	for _, s := range secrets {
		out = append(out, s.Key)
	}
	return out
}

func secretHash(secrets []Secret, key string) string {
	for _, s := range secrets {
		if s.Key == key {
			return s.ValueHash
		}
	}
	return ""
}
