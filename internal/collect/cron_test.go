package collect

import (
	"context"
	"os"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestCronCollector_Available(t *testing.T) {
	c := &CronCollector{}
	if !c.Available() {
		t.Fatalf("Available() = false, want true")
	}
}

func TestCronCollector_Collect(t *testing.T) {
	etcCrontab := readFixture(t, "testdata/etc-crontab.txt")
	cronDApp := readFixture(t, "testdata/cron.d-app.txt")
	passwd := readFixture(t, "testdata/etc-passwd.txt")
	crontabAlice := readFixture(t, "testdata/crontab-alice.txt")
	timersOut := readFixture(t, "testdata/systemctl-list-timers.json")

	c := &CronCollector{
		readFile: fixtureReadFile(map[string][]byte{
			"/etc/crontab":         etcCrontab,
			"/etc/cron.d/app.cron": cronDApp,
			"/etc/passwd":          passwd,
		}),
		readDir: fixtureReadDir(map[string][]os.DirEntry{
			"/etc/cron.d":      {fixtureDirEntry{name: "app.cron"}},
			"/etc/cron.hourly": {fixtureDirEntry{name: "logrotate"}},
		}),
		lookPath: alwaysFound,
		exec: fixtureExec(t, map[string][]byte{
			argKey("crontab", "-l", "-u", "root"):                     nil,
			argKey("crontab", "-l", "-u", "alice"):                    crontabAlice,
			argKey("systemctl", "list-timers", "--all", "-o", "json"): timersOut,
		}),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetOK {
		t.Fatalf("status = %v, want ok (err=%q)", f.Status, f.Err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}

	got := itemsByKey(f)

	if it, ok := got["cron:system:/etc/crontab:0"]; !ok || it.Attrs["command"] != "cd / && run-parts --report /etc/cron.hourly" {
		t.Errorf("missing/wrong /etc/crontab job 0: %+v", it)
	}
	if it, ok := got["cron:system:/etc/cron.d/app.cron:0"]; !ok || it.Attrs["user"] != "www-data" {
		t.Errorf("missing/wrong cron.d job: %+v", it)
	}
	if it, ok := got["cron:periodic:hourly:logrotate"]; !ok || it.Attrs["period"] != "hourly" {
		t.Errorf("missing/wrong periodic entry: %+v", it)
	}
	if it, ok := got["cron:user:alice:0"]; !ok || it.Attrs["schedule"] != "@reboot" {
		t.Errorf("missing/wrong alice job 0: %+v", it)
	}
	if it, ok := got["cron:user:alice:1"]; !ok || it.Attrs["command"] != "/home/alice/bin/nightly-backup.sh" {
		t.Errorf("missing/wrong alice job 1: %+v", it)
	}
	if it, ok := got["cron:timer:logrotate.timer"]; !ok {
		t.Errorf("missing systemd timer item")
	} else {
		if it.Attrs["activates"] != "logrotate.service" {
			t.Errorf("timer activates = %q", it.Attrs["activates"])
		}
		if it.Meta["next"] == "" {
			t.Errorf("timer Meta.next should be populated")
		}
		if _, present := it.Attrs["next"]; present {
			t.Errorf("timer next must not be in Attrs (volatile)")
		}
	}
	if _, ok := got["cron:user:daemon:0"]; ok {
		t.Errorf("daemon (nologin shell) should not have had crontab -l invoked")
	}

	f2, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	if f.Digest != f2.Digest {
		t.Fatalf("digest not stable across identical collections: %s != %s", f.Digest, f2.Digest)
	}
}

func TestCronCollector_MissingFilesAreNotErrors(t *testing.T) {
	c := &CronCollector{
		readFile: fixtureReadFile(nil),
		readDir:  fixtureReadDir(nil),
		lookPath: func(string) (string, error) { return "", os.ErrNotExist },
		exec:     fixtureExec(t, nil),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetOK {
		t.Fatalf("status = %v, want ok (err=%q)", f.Status, f.Err)
	}
	if len(f.Items) != 0 {
		t.Fatalf("got %d items, want 0", len(f.Items))
	}
}
