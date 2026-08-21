package revert

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// TestCronRefusesARedactedCommand is a secrets rule, inherited rather
// than restated: a cron command reaches the store through the redactor
// exactly as file content does, so a line rewind holds with a value
// taken out of it is not the line that was there.
//
// The kind table does not demote cron for redaction the way it does
// configs and sudoers, because most cron commands hold no secret and
// refusing all of them would be worse. So the refusal is per item, and
// this test is what keeps it from being dropped as unnecessary.
func TestCronRefusesARedactedCommand(t *testing.T) {
	redacted := redact.RedactText("/usr/bin/sync --password=hunter2hunter2")
	if !redact.ContainsRedaction(redacted) {
		t.Fatalf("the fixture is not actually redacted: %q — this test proves nothing", redacted)
	}

	h := newFakeHost(t).withFile("/etc/cron.d/sync", "0 * * * * root "+redacted+"\n", 0o644)
	c := change(t, 1, model.KindCronAdded, model.FacetCron, "cron:system:/etc/cron.d/sync:0",
		nil, attrs("schedule", "0 * * * *", "user", "root", "command", redacted, "file", "/etc/cron.d/sync"))

	opts, _, _ := testOptions(h, []model.Change{c}, 1)
	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if plan.Changes[0].Outcome != OutcomeRefused {
		t.Fatalf("outcome %s, want refused", plan.Changes[0].Outcome)
	}
	if !strings.Contains(plan.Changes[0].Reason, "secret") {
		t.Fatalf("the refusal does not explain itself: %q", plan.Changes[0].Reason)
	}
}

// TestCronRewritesTheLineItMeans proves a positional key does not lead
// to the wrong line being touched.
//
// The cron facet keys items by position, so the job this change
// describes may sit at a different index by the time revert runs.
// Matching on the line's own content is what makes that harmless.
func TestCronRewritesTheLineItMeans(t *testing.T) {
	const before = "# nightly jobs\n" +
		"0 2 * * * root /usr/bin/first\n" +
		"0 3 * * * root /usr/bin/backup --new\n" +
		"0 4 * * * root /usr/bin/third\n"

	h := newFakeHost(t).withFile("/etc/crontab", before, 0o644)
	c := change(t, 1, model.KindCronModified, model.FacetCron, "cron:system:/etc/crontab:1",
		attrs("schedule", "0 3 * * *", "user", "root", "command", "/usr/bin/backup --old", "file", "/etc/crontab"),
		attrs("schedule", "0 3 * * *", "user", "root", "command", "/usr/bin/backup --new", "file", "/etc/crontab"))

	opts, snap, _ := testOptions(h, []model.Change{c}, 1)
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	got, _ := h.ReadFile("/etc/crontab")
	want := "# nightly jobs\n" +
		"0 2 * * * root /usr/bin/first\n" +
		"0 3 * * * root /usr/bin/backup --old\n" +
		"0 4 * * * root /usr/bin/third\n"
	if string(got) != want {
		t.Fatalf("crontab is:\n%s\nwant:\n%s", got, want)
	}
}

// TestCronRefusesWhenTheJobIsAlreadyGone proves rewind does not append
// a duplicate or delete a neighbour when something else got there first.
func TestCronRefusesWhenTheJobIsAlreadyGone(t *testing.T) {
	h := newFakeHost(t).withFile("/etc/crontab", "0 2 * * * root /usr/bin/other\n", 0o644)
	c := change(t, 1, model.KindCronAdded, model.FacetCron, "cron:system:/etc/crontab:0",
		nil, attrs("schedule", "0 3 * * *", "user", "root", "command", "/usr/bin/backup", "file", "/etc/crontab"))

	opts, snap, _ := testOptions(h, []model.Change{c}, 1)
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	_, err := Apply(context.Background(), opts, plan)
	if !errors.Is(err, ErrDrift) {
		t.Fatalf("got %v, want ErrDrift", err)
	}
	got, _ := h.ReadFile("/etc/crontab")
	if string(got) != "0 2 * * * root /usr/bin/other\n" {
		t.Fatalf("the crontab was modified anyway: %q", got)
	}
}

// TestCronPeriodicAndTimersAreUnsupported proves the two shapes with no
// line to rewrite say so, rather than failing obscurely at apply time.
func TestCronPeriodicAndTimersAreUnsupported(t *testing.T) {
	for _, subject := range []string{"cron:periodic:daily:logrotate", "cron:timer:backup.timer"} {
		t.Run(subject, func(t *testing.T) {
			h := newFakeHost(t)
			c := change(t, 1, model.KindCronAdded, model.FacetCron, subject,
				nil, attrs("schedule", "daily", "command", "/usr/sbin/logrotate"))
			opts, _, _ := testOptions(h, []model.Change{c}, 1)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if plan.Changes[0].Outcome != OutcomeUnsupported {
				t.Fatalf("outcome %s, want unsupported", plan.Changes[0].Outcome)
			}
		})
	}
}

// TestSSHKeyRemovalMatchesByFingerprintNotByLine proves the removal
// finds the right key even when the line is spelled differently.
//
// The same key can carry different options and a different trailing
// comment. Matching on the literal line would leave the key in place;
// matching on a substring would delete somebody else's.
func TestSSHKeyRemovalMatchesByFingerprintNotByLine(t *testing.T) {
	// Two real, distinct ed25519 public keys.
	const keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP7cQ8lXQ6mxKV1z0oV0WbY0lHhMHkOGZdSpQ6VvXKzL"
	const keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBsK3vCzHnGZ5nkm4kNCkH7cGcHXCq0MvXWvKJ8m1ZqR"

	fpA, ok := collectFingerprint(t, keyA)
	if !ok {
		t.Fatal("the fixture key does not parse; this test would prove nothing")
	}

	content := "# team keys\n" +
		`command="/usr/bin/deploy",no-pty ` + keyA + " added-by-agent\n" +
		keyB + " alice@laptop\n"

	h := newFakeHost(t).withFile("/root/.ssh/authorized_keys", content, 0o600)
	c := change(t, 1, model.KindIdentitySSHKeyAdded, model.FacetIdentity,
		"identity:sshkey:root:ssh-ed25519:"+fpA, nil,
		attrs("user", "root", "keytype", "ssh-ed25519", "fingerprint", fpA, "home", "/root"))

	opts, snap, _ := testOptions(h, []model.Change{c}, 1)
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if !plan.Guarded {
		t.Fatal("removing an SSH key was not treated as able to lock the operator out")
	}
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	got, _ := h.ReadFile("/root/.ssh/authorized_keys")
	if strings.Contains(string(got), keyA) {
		t.Fatal("the added key is still there")
	}
	if !strings.Contains(string(got), keyB) {
		t.Fatal("somebody else's key was removed too")
	}
	if !strings.Contains(string(got), "# team keys") {
		t.Fatal("the file's comments were lost")
	}
}

// TestSudoersRestoreWritesTheModeSudoDemands proves rewind writes 0440
// rather than whatever the file happened to have.
//
// sudo refuses to read a policy file that is group- or world-writable,
// so restoring a recorded-but-wrong mode would leave sudo broken on a
// machine where the revert reported success.
func TestSudoersRestoreWritesTheModeSudoDemands(t *testing.T) {
	h := newFakeHost(t).withBinary("visudo")
	h.withFile("/etc/sudoers.d/app", "app ALL=(ALL) NOPASSWD: ALL\n", 0o666)

	c := change(t, 1, model.KindIdentitySudoerModified, model.FacetIdentity, "identity:sudoers:/etc/sudoers.d/app",
		attrs("storage", "content", "redacted_lines", "0", "sha256", "old", "content", "app ALL=(ALL) ALL\n"),
		attrs("storage", "content", "redacted_lines", "0", "sha256", "new", "content", "app ALL=(ALL) NOPASSWD: ALL\n"))

	opts, snap, _ := testOptions(h, []model.Change{c}, 1)
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	info, _ := h.Stat("/etc/sudoers.d/app")
	if info.Mode.Perm() != 0o440 {
		t.Fatalf("mode is %04o, want 0440", info.Mode.Perm())
	}
	got, _ := h.ReadFile("/etc/sudoers.d/app")
	if string(got) != "app ALL=(ALL) ALL\n" {
		t.Fatalf("content is %q, want the earlier rules", got)
	}
	if !h.ranCommand("visudo -c -f") {
		t.Fatalf("the sudo policy was written without being checked; commands run were %v", h.runs)
	}
}

// TestSudoersMainFileIsNeverDeleted proves the one sudoers path that
// must always exist is never the target of a removal.
func TestSudoersMainFileIsNeverDeleted(t *testing.T) {
	h := newFakeHost(t).withBinary("visudo").withFile("/etc/sudoers", "root ALL=(ALL) ALL\n", 0o440)
	c := change(t, 1, model.KindIdentitySudoerAdded, model.FacetIdentity, "identity:sudoers:/etc/sudoers",
		nil, attrs("storage", "content", "redacted_lines", "0", "content", "root ALL=(ALL) ALL\n"))

	opts, _, _ := testOptions(h, []model.Change{c}, 1)
	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err == nil {
		t.Fatal("Apply deleted sudo's main policy file")
	}
	if _, err := h.ReadFile("/etc/sudoers"); err != nil {
		t.Fatal("/etc/sudoers was removed")
	}
}

// TestServiceInverseIsExact walks every service kind the executor
// claims and checks the command it would run.
//
// The mapping is the whole executor, so a table-driven check over it is
// the whole test. An inverse that drifted — disable where enable was
// meant — would be a revert that quietly did the opposite of what the
// operator asked for.
func TestServiceInverseIsExact(t *testing.T) {
	cases := []struct {
		kind model.ChangeKind
		want string
	}{
		{model.KindServiceStarted, "systemctl stop redis.service"},
		{model.KindServiceStopped, "systemctl start redis.service"},
		{model.KindServiceEnabled, "systemctl disable redis.service"},
		{model.KindServiceDisabled, "systemctl enable redis.service"},
		{model.KindServiceMasked, "systemctl unmask redis.service"},
		{model.KindServiceUnmasked, "systemctl mask redis.service"},
	}
	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			h := newFakeHost(t)
			c := change(t, 1, tc.kind, model.FacetServices, "unit:redis.service",
				attrs("active", "inactive"), attrs("active", "active"))
			opts, snap, _ := testOptions(h, []model.Change{c}, 1)
			noDrift(snap, c)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if _, err := Apply(context.Background(), opts, plan); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if !h.ranCommand(tc.want) {
				t.Fatalf("commands run were %v, want %q", h.runs, tc.want)
			}
		})
	}
}

// TestServiceRefusesAnOptionShapedUnitName proves a name off a change
// record cannot be read as a flag.
//
// There is no shell anywhere in this package, so this is not about
// quoting. It is about systemctl reading a leading dash as an option,
// which turns "stop this service" into something else entirely.
func TestServiceRefusesAnOptionShapedUnitName(t *testing.T) {
	for _, unit := range []string{"--now", "-f", "redis.service; rm -rf /", "a/b.service"} {
		t.Run(unit, func(t *testing.T) {
			h := newFakeHost(t)
			c := change(t, 1, model.KindServiceStarted, model.FacetServices, "unit:"+unit,
				attrs("active", "inactive"), attrs("active", "active"))
			opts, _, _ := testOptions(h, []model.Change{c}, 1)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if plan.Changes[0].Outcome == OutcomeApplicable {
				t.Fatalf("%q was accepted as a service name", unit)
			}
		})
	}
}

// TestConfigRestoreRefusesRedactedContent proves the secrets rule
// reaches the executor as well as the kind table.
func TestConfigRestoreRefusesRedactedContent(t *testing.T) {
	h := newFakeHost(t).withFile("/etc/hosts", "127.0.0.1 localhost\n", 0o644)
	c := change(t, 1, model.KindConfigModified, model.FacetConfigs,
		model.ConfigFileItemPrefix+"/etc/hosts",
		attrs("storage", "content", "redacted_lines", "2", "sha256", "old", "mode", "0644", "uid", "0", "gid", "0"),
		attrs("storage", "content", "redacted_lines", "0", "sha256", "new", "mode", "0644", "uid", "0", "gid", "0"))

	opts, _, _ := testOptions(h, []model.Change{c}, 1)
	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if plan.Changes[0].Outcome != OutcomeRefused {
		t.Fatalf("outcome %s, want refused", plan.Changes[0].Outcome)
	}
}

// collectFingerprint computes a key's fingerprint the way the collector
// does, so a test fixture and the executor cannot disagree.
func collectFingerprint(t *testing.T, line string) (string, bool) {
	t.Helper()
	return authorizedKeyFingerprintForTest(line)
}
