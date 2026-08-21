package diff

import (
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// transitionCase drives one classifier with one item transition. A nil
// side means the item was absent, so the same table expresses
// creations, deletions and modifications.
type transitionCase struct {
	name string
	// facet the items belong to.
	facet model.FacetKind
	// before and after are item builders; nil means absent.
	before *model.Item
	after  *model.Item
	// want is the expected kind, or "" for "no change should be
	// reported". The "" rows are the important ones: they are where a
	// differ invents changes that did not happen.
	want model.ChangeKind
	// wantSeverity is checked when non-nil, to pin the escalators that
	// matter most.
	wantSeverity *model.Severity
}

func ptr(s model.Severity) *model.Severity { return &s }

func runTransitions(t *testing.T, cases []transitionCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var beforeItems, afterItems []model.Item
			if tt.before != nil {
				beforeItems = append(beforeItems, *tt.before)
			}
			if tt.after != nil {
				afterItems = append(afterItems, *tt.after)
			}
			changes := diffFacets(t,
				facet(t, tt.facet, beforeItems...),
				facet(t, tt.facet, afterItems...))

			if tt.want == "" {
				if len(changes) != 0 {
					t.Fatalf("expected no change, got %v", kindsOf(changes))
				}
				return
			}
			c := onlyChange(t, changes)
			if c.Kind != tt.want {
				t.Errorf("kind = %q, want %q", c.Kind, tt.want)
			}
			if c.Facet != tt.facet {
				t.Errorf("facet = %q, want %q", c.Facet, tt.facet)
			}
			if tt.wantSeverity != nil && c.Severity != *tt.wantSeverity {
				t.Errorf("severity = %v, want %v", c.Severity, *tt.wantSeverity)
			}
		})
	}
}

func it(key string, kv ...string) *model.Item {
	i := item(key, kv...)
	return &i
}

func TestPortsClassifier(t *testing.T) {
	runTransitions(t, []transitionCase{
		{
			name:  "a wildcard bind is a public port and is critical",
			facet: model.FacetPorts,
			after: it("port:tcp:0.0.0.0:6379", "proto", "tcp", "address", "0.0.0.0", "port", "6379",
				"bind_class", "public", "process", "redis-server"),
			want:         model.KindPortOpenedPublic,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:  "a specific-address bind is a private port",
			facet: model.FacetPorts,
			after: it("port:tcp:192.168.1.5:6379", "proto", "tcp", "address", "192.168.1.5", "port", "6379",
				"bind_class", "private", "process", "redis-server"),
			want: model.KindPortOpenedPrivate,
		},
		{
			name:  "a loopback bind is its own kind",
			facet: model.FacetPorts,
			after: it("port:tcp:127.0.0.1:631", "proto", "tcp", "address", "127.0.0.1", "port", "631",
				"bind_class", "loopback", "process", "cupsd"),
			want: model.KindPortOpenedLoopback,
		},
		{
			name:  "a socket that went away is closed",
			facet: model.FacetPorts,
			before: it("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22",
				"bind_class", "public", "process", "sshd"),
			want: model.KindPortClosed,
		},
		{
			name:  "a different process on a public port is high",
			facet: model.FacetPorts,
			before: it("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0", "port", "80",
				"bind_class", "public", "process", "nginx"),
			after: it("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0", "port", "80",
				"bind_class", "public", "process", "python3"),
			want:         model.KindPortProcessChanged,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:  "the same swap on loopback stays at the base severity",
			facet: model.FacetPorts,
			before: it("port:tcp:127.0.0.1:80", "proto", "tcp", "address", "127.0.0.1", "port", "80",
				"bind_class", "loopback", "process", "nginx"),
			after: it("port:tcp:127.0.0.1:80", "proto", "tcp", "address", "127.0.0.1", "port", "80",
				"bind_class", "loopback", "process", "python3"),
			want:         model.KindPortProcessChanged,
			wantSeverity: ptr(model.SeverityMedium),
		},
		{
			// ss without CAP_NET_ADMIN cannot attribute a socket to a
			// process. Running the daemon as root after running it
			// unprivileged must not report every socket as changed.
			name:  "gaining process attribution is not a change",
			facet: model.FacetPorts,
			before: it("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22",
				"bind_class", "public", "process", ""),
			after: it("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22",
				"bind_class", "public", "process", "sshd"),
			want: "",
		},
		{
			name:  "losing process attribution is not a change either",
			facet: model.FacetPorts,
			before: it("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22",
				"bind_class", "public", "process", "sshd"),
			after: it("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22",
				"bind_class", "public", "process", ""),
			want: "",
		},
	})
}

func TestServicesClassifier(t *testing.T) {
	unit := func(load, active, sub, enabled string) *model.Item {
		return it("unit:nginx.service", "load", load, "active", active, "sub", sub, "enabled", enabled)
	}
	runTransitions(t, []transitionCase{
		{
			name:         "a new unit that is already enabled is high",
			facet:        model.FacetServices,
			after:        unit("loaded", "active", "running", "enabled"),
			want:         model.KindServiceAdded,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:   "a unit that vanished",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "enabled"),
			want:   model.KindServiceRemoved,
		},
		{
			name:         "stopping an enabled service is high",
			facet:        model.FacetServices,
			before:       unit("loaded", "active", "running", "enabled"),
			after:        unit("loaded", "inactive", "dead", "enabled"),
			want:         model.KindServiceStopped,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:         "stopping a disabled service stays at the base severity",
			facet:        model.FacetServices,
			before:       unit("loaded", "active", "running", "disabled"),
			after:        unit("loaded", "inactive", "dead", "disabled"),
			want:         model.KindServiceStopped,
			wantSeverity: ptr(model.SeverityMedium),
		},
		{
			name:   "starting a service",
			facet:  model.FacetServices,
			before: unit("loaded", "inactive", "dead", "enabled"),
			after:  unit("loaded", "active", "running", "enabled"),
			want:   model.KindServiceStarted,
		},
		{
			name:   "a service that failed",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "enabled"),
			after:  unit("loaded", "failed", "failed", "enabled"),
			want:   model.KindServiceFailed,
		},
		{
			name:   "enabling outranks starting in the same window",
			facet:  model.FacetServices,
			before: unit("loaded", "inactive", "dead", "disabled"),
			after:  unit("loaded", "active", "running", "enabled"),
			want:   model.KindServiceEnabled,
		},
		{
			name:   "disabling",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "enabled"),
			after:  unit("loaded", "active", "running", "disabled"),
			want:   model.KindServiceDisabled,
		},
		{
			name:   "masking arrives on the load axis and still reads as masked",
			facet:  model.FacetServices,
			before: unit("loaded", "inactive", "dead", "disabled"),
			after:  unit("masked", "inactive", "dead", "masked"),
			want:   model.KindServiceMasked,
		},
		{
			name:   "unmasking",
			facet:  model.FacetServices,
			before: unit("masked", "inactive", "dead", "masked"),
			after:  unit("loaded", "inactive", "dead", "disabled"),
			want:   model.KindServiceUnmasked,
		},
		{
			name:   "a unit file that stopped resolving",
			facet:  model.FacetServices,
			before: unit("loaded", "inactive", "dead", "disabled"),
			after:  unit("not-found", "inactive", "dead", "disabled"),
			want:   model.KindServiceUnitChanged,
		},
		{
			name:   "static to enabled is an enablement change we cannot name better",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "static"),
			after:  unit("loaded", "active", "running", "generated"),
			want:   model.KindServiceEnablementChanged,
		},
		{
			// The 15-minute interval timer will eventually catch a
			// Restart=always service mid-bounce. Reporting that as a
			// stop every time would train the operator to ignore the
			// services facet entirely.
			name:   "a service caught mid-restart reports nothing",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "enabled"),
			after:  unit("loaded", "activating", "auto-restart", "enabled"),
			want:   "",
		},
		{
			name:   "clearing a failed flag is not a state change",
			facet:  model.FacetServices,
			before: unit("loaded", "failed", "failed", "enabled"),
			after:  unit("loaded", "inactive", "dead", "enabled"),
			want:   "",
		},
		{
			// list-unit-files failing backfills "" across every unit
			// on the box. Without the unknown-value rule this reports
			// a few hundred spurious enablement changes.
			name:   "an unobserved enablement is not a change",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "enabled"),
			after:  unit("loaded", "active", "running", ""),
			want:   "",
		},
		{
			name:   "sub-state churn alone is not a change",
			facet:  model.FacetServices,
			before: unit("loaded", "active", "running", "enabled"),
			after:  unit("loaded", "active", "exited", "enabled"),
			want:   "",
		},
	})
}

func TestPackagesClassifier(t *testing.T) {
	dpkg := func(version, status string) *model.Item {
		return it("pkg:dpkg:nginx", "source", "dpkg", "version", version, "status", status)
	}
	const installed = "install ok installed"
	const configFiles = "deinstall ok config-files"

	runTransitions(t, []transitionCase{
		{
			name:  "a package that appeared",
			facet: model.FacetPackages,
			after: dpkg("1.22.1-9", installed),
			want:  model.KindPackageInstalled,
		},
		{
			name:   "a purged package leaves the item entirely",
			facet:  model.FacetPackages,
			before: dpkg("1.22.1-9", installed),
			want:   model.KindPackageRemoved,
		},
		{
			// The common case: apt remove leaves the item behind at
			// config-files. A differ that only did set difference
			// would miss every non-purging removal on the box.
			name:   "apt remove is a status transition, not a deletion",
			facet:  model.FacetPackages,
			before: dpkg("1.22.1-9", installed),
			after:  dpkg("1.22.1-9", configFiles),
			want:   model.KindPackageRemoved,
		},
		{
			name:   "reinstalling over config-files is an installation",
			facet:  model.FacetPackages,
			before: dpkg("1.22.1-9", configFiles),
			after:  dpkg("1.22.1-9", installed),
			want:   model.KindPackageInstalled,
		},
		{
			name:   "a newer version is an upgrade",
			facet:  model.FacetPackages,
			before: dpkg("1.22.1-9", installed),
			after:  dpkg("1.24.0-1", installed),
			want:   model.KindPackageUpgraded,
		},
		{
			name:         "an older version is a downgrade and is high",
			facet:        model.FacetPackages,
			before:       dpkg("1.24.0-1", installed),
			after:        dpkg("1.22.1-9", installed),
			want:         model.KindPackageDowngraded,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:   "a hold is a status change",
			facet:  model.FacetPackages,
			before: dpkg("1.22.1-9", installed),
			after:  dpkg("1.22.1-9", "hold ok installed"),
			want:   model.KindPackageStatusChanged,
		},
		{
			// flatpak version strings have no defined ordering, and
			// guessing a direction is worse than saying we cannot tell.
			name:   "an unorderable version reports only that it changed",
			facet:  model.FacetPackages,
			before: it("pkg:flatpak:org.mozilla.firefox", "source", "flatpak", "version", "118.0.1", "branch", "stable", "origin", "flathub"),
			after:  it("pkg:flatpak:org.mozilla.firefox", "source", "flatpak", "version", "119.0", "branch", "stable", "origin", "flathub"),
			want:   model.KindPackageVersionChanged,
		},
		{
			name:   "a snap revision going backwards is a downgrade",
			facet:  model.FacetPackages,
			before: it("pkg:snap:core20", "source", "snap", "version", "20230622", "revision", "1974"),
			after:  it("pkg:snap:core20", "source", "snap", "version", "20230101", "revision", "1800"),
			want:   model.KindPackageDowngraded,
		},
	})
}

func TestConfigsClassifier(t *testing.T) {
	file := func(kv ...string) *model.Item {
		base := []string{"type", "file", "mode", "0644", "uid", "0", "gid", "0", "size", "100",
			model.AttrSHA256, "aaa", model.AttrStorage, model.StorageContent,
			model.AttrStoredSHA256, "aaa", model.AttrRedactedLines, "0"}
		return it("config:file:/etc/nginx/nginx.conf", append(base, kv...)...)
	}
	runTransitions(t, []transitionCase{
		{name: "a new config file", facet: model.FacetConfigs, after: file(), want: model.KindConfigCreated},
		{name: "a deleted config file", facet: model.FacetConfigs, before: file(), want: model.KindConfigDeleted},
		{
			name:   "an edit",
			facet:  model.FacetConfigs,
			before: file(),
			after:  file(model.AttrSHA256, "bbb", model.AttrStoredSHA256, "bbb", "size", "120"),
			want:   model.KindConfigModified,
		},
		{
			name:   "a chmod",
			facet:  model.FacetConfigs,
			before: file(),
			after:  file("mode", "0600"),
			want:   model.KindConfigPermissionsChanged,
		},
		{
			name:   "an edit outranks a simultaneous chmod",
			facet:  model.FacetConfigs,
			before: file(),
			after:  file(model.AttrSHA256, "bbb", model.AttrStoredSHA256, "bbb", "mode", "0600"),
			want:   model.KindConfigModified,
		},
		{
			// The allowlist-escape threat the collector watches for.
			// sha256 goes to "" across the swap, which the
			// unknown-value rule suppresses, so without a dedicated
			// kind this would report nothing at all.
			name:   "a file replaced by a symlink is critical",
			facet:  model.FacetConfigs,
			before: file(),
			after: it("config:file:/etc/nginx/nginx.conf", "type", "symlink", "mode", "0777",
				"uid", "0", "gid", "0", "size", "20", model.AttrSHA256, "",
				model.AttrStorage, model.StorageNone, "reason", "not_regular", "target", "/root/.ssh/id_rsa"),
			want:         model.KindConfigTypeChanged,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:  "a symlink repointed elsewhere",
			facet: model.FacetConfigs,
			before: it("config:file:/etc/nginx/link", "type", "symlink", "mode", "0777", "uid", "0", "gid", "0",
				"size", "10", model.AttrSHA256, "", model.AttrStorage, model.StorageNone, "target", "/etc/a"),
			after: it("config:file:/etc/nginx/link", "type", "symlink", "mode", "0777", "uid", "0", "gid", "0",
				"size", "10", model.AttrSHA256, "", model.AttrStorage, model.StorageNone, "target", "/etc/b"),
			want: model.KindConfigSymlinkTargetChange,
		},
		{
			// The subtle one. The byte budget ran out on this run, so
			// the file was demoted to metadata — but sha256 proves the
			// bytes are identical. Reporting a modification here would
			// be rewind inventing a change about itself.
			name:   "a storage demotion with an identical hash is not a change",
			facet:  model.FacetConfigs,
			before: file(),
			after:  file(model.AttrStorage, model.StorageMetadata, "reason", "budget", model.AttrStoredSHA256, ""),
			want:   "",
		},
		{
			// An unreadable or oversize file has no hash on either
			// side, so size is the only evidence left.
			name:  "an unreadable file that changed size is still a modification",
			facet: model.FacetConfigs,
			before: it("config:file:/etc/secret.env", "type", "file", "mode", "0600", "uid", "0", "gid", "0",
				"size", "100", model.AttrSHA256, "", model.AttrStorage, model.StorageMetadata, "reason", "unreadable"),
			after: it("config:file:/etc/secret.env", "type", "file", "mode", "0600", "uid", "0", "gid", "0",
				"size", "180", model.AttrSHA256, "", model.AttrStorage, model.StorageMetadata, "reason", "unreadable"),
			want: model.KindConfigModified,
		},
		{
			name:  "an sshd_config edit is critical because of where it lives",
			facet: model.FacetConfigs,
			before: it("config:file:/etc/ssh/sshd_config", "type", "file", "mode", "0644", "uid", "0", "gid", "0",
				"size", "3000", model.AttrSHA256, "aaa", model.AttrStorage, model.StorageContent,
				model.AttrStoredSHA256, "aaa", model.AttrRedactedLines, "0"),
			after: it("config:file:/etc/ssh/sshd_config", "type", "file", "mode", "0644", "uid", "0", "gid", "0",
				"size", "3010", model.AttrSHA256, "bbb", model.AttrStorage, model.StorageContent,
				model.AttrStoredSHA256, "bbb", model.AttrRedactedLines, "0"),
			want:         model.KindConfigModified,
			wantSeverity: ptr(model.SeverityCritical),
		},
	})
}

func TestSecretItemClassifier(t *testing.T) {
	secret := func(hash, occurrences string) *model.Item {
		return it("config:secret:/etc/nginx/app.env:DB_PASSWORD",
			"path", "/etc/nginx/app.env", "key", "DB_PASSWORD",
			"value_sha256", hash, "occurrences", occurrences)
	}
	runTransitions(t, []transitionCase{
		{name: "a new credential key", facet: model.FacetConfigs, after: secret("abc123", "1"), want: model.KindSecretKeyAdded},
		{name: "a credential key that went away", facet: model.FacetConfigs, before: secret("abc123", "1"), want: model.KindSecretKeyRemoved},
		{
			name:   "a rotated value",
			facet:  model.FacetConfigs,
			before: secret("abc123", "1"),
			after:  secret("def456", "1"),
			want:   model.KindSecretValueChanged,
		},
		{
			// ValueHash already folds every occurrence in file order,
			// so a duplicated line changes the count without changing
			// any value.
			name:   "a duplicated line is not a rotated credential",
			facet:  model.FacetConfigs,
			before: secret("abc123", "1"),
			after:  secret("abc123", "2"),
			want:   "",
		},
	})
}

func TestCronClassifier(t *testing.T) {
	job := func(idx, schedule, command, user string) *model.Item {
		return it("cron:system:/etc/crontab:"+idx, "file", "/etc/crontab",
			"schedule", schedule, "command", command, "user", user)
	}
	runTransitions(t, []transitionCase{
		{
			name:         "a new root job is high",
			facet:        model.FacetCron,
			after:        job("0", "17 * * * *", "/usr/local/bin/backup.sh", "root"),
			want:         model.KindCronAdded,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:         "a new job as an unprivileged user stays at the base severity",
			facet:        model.FacetCron,
			after:        job("0", "17 * * * *", "/usr/local/bin/backup.sh", "www-data"),
			want:         model.KindCronAdded,
			wantSeverity: ptr(model.SeverityMedium),
		},
		{
			// run-parts scripts execute as root but carry no user
			// attribute, so the escalation has to reach them through
			// the subject instead.
			name:         "a new run-parts script is high without a user attribute",
			facet:        model.FacetCron,
			after:        it("cron:periodic:daily:backup", "period", "daily", "name", "backup"),
			want:         model.KindCronAdded,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:   "a timer that now runs something else",
			facet:  model.FacetCron,
			before: it("cron:timer:logrotate.timer", "activates", "logrotate.service"),
			after:  it("cron:timer:logrotate.timer", "activates", "evil.service"),
			want:   model.KindCronModified,
		},
		{
			// Content pairing alone would call this a removal plus an
			// addition. The second, coarser pairing pass within the
			// same file recognises it as one job being edited.
			name:         "a job whose command changed in place",
			facet:        model.FacetCron,
			before:       job("0", "17 * * * *", "/usr/local/bin/backup.sh", "root"),
			after:        job("0", "17 * * * *", "/tmp/evil.sh", "root"),
			want:         model.KindCronModified,
			wantSeverity: ptr(model.SeverityHigh),
		},
	})
}

// TestCronClassifier_ReindexingIsNotAChange covers the case a single
// transition table cannot express: two items before, two after, with
// the indices shifted by an insertion above them.
func TestCronClassifier_ReindexingIsNotAChange(t *testing.T) {
	job := func(idx, command string) model.Item {
		return item("cron:system:/etc/crontab:"+idx, "file", "/etc/crontab",
			"schedule", "17 * * * *", "command", command, "user", "root")
	}
	before := facet(t, model.FacetCron, job("0", "/a.sh"), job("1", "/b.sh"))
	after := facet(t, model.FacetCron, job("0", "/new.sh"), job("1", "/a.sh"), job("2", "/b.sh"))

	changes := diffFacets(t, before, after)
	c := onlyChange(t, changes)
	if c.Kind != model.KindCronAdded {
		t.Fatalf("kind = %q, want %q", c.Kind, model.KindCronAdded)
	}
	if got := c.After["command"]; got != "/new.sh" {
		t.Errorf("the reported addition is %q, want the inserted job /new.sh", got)
	}
}

func TestIdentityClassifier(t *testing.T) {
	user := func(uid, gid, home, shell string) *model.Item {
		return it("identity:user:deploy", "uid", uid, "gid", gid, "home", home, "shell", shell)
	}
	runTransitions(t, []transitionCase{
		{
			name:         "a new user with a login shell is high",
			facet:        model.FacetIdentity,
			after:        user("1001", "1001", "/home/deploy", "/bin/bash"),
			want:         model.KindIdentityUserAdded,
			wantSeverity: ptr(model.SeverityHigh),
		},
		{
			name:         "a new service account is low",
			facet:        model.FacetIdentity,
			after:        user("998", "998", "/nonexistent", "/usr/sbin/nologin"),
			want:         model.KindIdentitySystemUserAdded,
			wantSeverity: ptr(model.SeverityLow),
		},
		{
			name:         "a new uid 0 account is critical however it is shelled",
			facet:        model.FacetIdentity,
			after:        user("0", "0", "/root", "/usr/sbin/nologin"),
			want:         model.KindIdentitySystemUserAdded,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:         "an account that moved to uid 0 is critical",
			facet:        model.FacetIdentity,
			before:       user("1001", "1001", "/home/deploy", "/bin/bash"),
			after:        user("0", "1001", "/home/deploy", "/bin/bash"),
			want:         model.KindIdentityUIDChanged,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:   "giving a service account a shell enables login",
			facet:  model.FacetIdentity,
			before: user("998", "998", "/nonexistent", "/usr/sbin/nologin"),
			after:  user("998", "998", "/nonexistent", "/bin/bash"),
			want:   model.KindIdentityLoginEnabled,
		},
		{
			name:   "taking a shell away disables login",
			facet:  model.FacetIdentity,
			before: user("1001", "1001", "/home/deploy", "/bin/bash"),
			after:  user("1001", "1001", "/home/deploy", "/bin/false"),
			want:   model.KindIdentityLoginDisabled,
		},
		{
			name:         "swapping one login shell for another is a preference",
			facet:        model.FacetIdentity,
			before:       user("1001", "1001", "/home/deploy", "/bin/bash"),
			after:        user("1001", "1001", "/home/deploy", "/bin/zsh"),
			want:         model.KindIdentityShellChanged,
			wantSeverity: ptr(model.SeverityLow),
		},
		{
			// An empty shell field means /bin/sh, so this is a login
			// account. The services facet's "empty means unobserved"
			// rule emphatically does not apply here.
			name:   "an empty shell is a login shell, not an unobserved one",
			facet:  model.FacetIdentity,
			before: user("998", "998", "/nonexistent", "/usr/sbin/nologin"),
			after:  user("998", "998", "/nonexistent", ""),
			want:   model.KindIdentityLoginEnabled,
		},
		{
			name:   "a moved home directory",
			facet:  model.FacetIdentity,
			before: user("1001", "1001", "/home/deploy", "/bin/bash"),
			after:  user("1001", "1001", "/srv/deploy", "/bin/bash"),
			want:   model.KindIdentityHomeChanged,
		},
		{
			name:         "someone joining the sudo group is critical",
			facet:        model.FacetIdentity,
			before:       it("identity:group:sudo", "gid", "27", "members", "alice"),
			after:        it("identity:group:sudo", "gid", "27", "members", "alice,mallory"),
			want:         model.KindIdentityGroupMembersChanged,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:         "someone joining the docker group is critical too",
			facet:        model.FacetIdentity,
			before:       it("identity:group:docker", "gid", "999", "members", ""),
			after:        it("identity:group:docker", "gid", "999", "members", "mallory"),
			want:         model.KindIdentityGroupMembersChanged,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:         "an ordinary group membership change is medium",
			facet:        model.FacetIdentity,
			before:       it("identity:group:staff", "gid", "50", "members", "alice"),
			after:        it("identity:group:staff", "gid", "50", "members", "alice,bob"),
			want:         model.KindIdentityGroupMembersChanged,
			wantSeverity: ptr(model.SeverityMedium),
		},
		{
			name:  "a new sudoers drop-in is critical",
			facet: model.FacetIdentity,
			after: it("identity:sudoers:/etc/sudoers.d/app", model.AttrStorage, model.StorageContent,
				model.AttrRedactedLines, "0", "sha256", "aaa", "content", "deploy ALL=(ALL) NOPASSWD: ALL"),
			want:         model.KindIdentitySudoerAdded,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:  "an edit to /etc/sudoers itself is critical",
			facet: model.FacetIdentity,
			before: it("identity:sudoers:/etc/sudoers", model.AttrStorage, model.StorageContent,
				model.AttrRedactedLines, "0", "sha256", "aaa", "content", "root ALL=(ALL:ALL) ALL"),
			after: it("identity:sudoers:/etc/sudoers", model.AttrStorage, model.StorageContent,
				model.AttrRedactedLines, "0", "sha256", "bbb", "content", "root ALL=(ALL:ALL) ALL\n%staff ALL=(ALL) NOPASSWD: ALL"),
			want:         model.KindIdentitySudoerModified,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:  "an edited sudoers drop-in",
			facet: model.FacetIdentity,
			before: it("identity:sudoers:/etc/sudoers.d/app", model.AttrStorage, model.StorageContent,
				model.AttrRedactedLines, "0", "sha256", "aaa", "content", "a"),
			after: it("identity:sudoers:/etc/sudoers.d/app", model.AttrStorage, model.StorageContent,
				model.AttrRedactedLines, "0", "sha256", "bbb", "content", "b"),
			want: model.KindIdentitySudoerModified,
		},
		{
			name:  "a new SSH key is critical",
			facet: model.FacetIdentity,
			after: it("identity:sshkey:alice:ssh-ed25519:SHA256:abc", "user", "alice",
				"keytype", "ssh-ed25519", "fingerprint", "SHA256:abc"),
			want:         model.KindIdentitySSHKeyAdded,
			wantSeverity: ptr(model.SeverityCritical),
		},
		{
			name:  "a removed SSH key",
			facet: model.FacetIdentity,
			before: it("identity:sshkey:alice:ssh-ed25519:SHA256:abc", "user", "alice",
				"keytype", "ssh-ed25519", "fingerprint", "SHA256:abc"),
			want: model.KindIdentitySSHKeyRemoved,
		},
	})
}

// TestIdentity_SSHKeyRotationIsAddPlusRemove pins the consequence of
// the fingerprint living in the ItemKey.
func TestIdentity_SSHKeyRotationIsAddPlusRemove(t *testing.T) {
	before := facet(t, model.FacetIdentity,
		item("identity:sshkey:alice:ssh-ed25519:SHA256:old", "user", "alice", "keytype", "ssh-ed25519", "fingerprint", "SHA256:old"))
	after := facet(t, model.FacetIdentity,
		item("identity:sshkey:alice:ssh-ed25519:SHA256:new", "user", "alice", "keytype", "ssh-ed25519", "fingerprint", "SHA256:new"))

	changes := diffFacets(t, before, after)
	if len(changes) != 2 {
		t.Fatalf("got %v, want an add and a remove", kindsOf(changes))
	}
	got := map[model.ChangeKind]bool{}
	for _, c := range changes {
		got[c.Kind] = true
	}
	if !got[model.KindIdentitySSHKeyAdded] || !got[model.KindIdentitySSHKeyRemoved] {
		t.Errorf("got %v, want both an add and a remove", kindsOf(changes))
	}
}
