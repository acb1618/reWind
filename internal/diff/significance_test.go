package diff

import (
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestClassOf_LongestPrefixWins(t *testing.T) {
	tests := []struct {
		name  string
		key   model.ItemKey
		attr  string
		want  attrClass
		known bool
	}{
		// config:secret: must beat config:file: even though neither is
		// a prefix of the other — the point is that a more specific
		// rule is not shadowed by a shorter one.
		{"a secret item's path is key-derived", "config:secret:/etc/a.env:K", "path", attrIgnored, true},
		{"a file item's hash is unknownable", "config:file:/etc/a.conf", model.AttrSHA256, attrUnknownable, true},
		{"a file item's storage is observational", "config:file:/etc/a.conf", model.AttrStorage, attrIgnored, true},
		{"a file item's size is real evidence", "config:file:/etc/a.conf", "size", attrSignificant, true},
		// fw:raw: overrides the general fw: rule for backend.
		{"the raw item's backend is key-derived", "fw:raw:ufw", "backend", attrIgnored, true},
		{"the backend item's backend is the whole point", "fw:backend", "backend", attrSignificant, true},
		{"a rule's chain is key-derived", "fw:nft:inet/filter:input:0", "chain", attrIgnored, true},
		// cron:periodic: overrides the general cron: rules.
		{"a periodic entry's name is key-derived", "cron:periodic:daily:job", "name", attrIgnored, true},
		{"a job's command is real", "cron:system:/etc/crontab:0", "command", attrSignificant, true},
		{"an unruled attribute defaults to significant and is flagged", "unit:x.service", "novel", attrSignificant, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, known := classOf(tt.key, tt.attr)
			if got != tt.want {
				t.Errorf("class = %v, want %v", got, tt.want)
			}
			if known != tt.known {
				t.Errorf("known = %v, want %v", known, tt.known)
			}
		})
	}
}

// TestChanged_EmptyIsUnknownOnlyWhereDeclared is the rule that a
// blanket "empty means unobserved" would get wrong. It is true for a
// service's enablement and a file's hash. It is false for a user's
// shell — empty there means /bin/sh — and for a group's members, where
// empty means the group is empty.
func TestChanged_EmptyIsUnknownOnlyWhereDeclared(t *testing.T) {
	tests := []struct {
		name        string
		key         model.ItemKey
		attr        string
		from, to    string
		wantChanged bool
	}{
		{"an unobserved enablement", "unit:nginx.service", "enabled", "enabled", "", false},
		{"a regained enablement", "unit:nginx.service", "enabled", "", "enabled", false},
		{"a real enablement change", "unit:nginx.service", "enabled", "enabled", "disabled", true},
		{"a file that stopped being hashed", "config:file:/etc/a.conf", model.AttrSHA256, "aaa", "", false},
		{"a real content change", "config:file:/etc/a.conf", model.AttrSHA256, "aaa", "bbb", true},
		{"an unattributed socket", "port:tcp:0.0.0.0:22", "process", "sshd", "", false},
		// The three that must NOT inherit the rule.
		{"a shell cleared to the default is a real change", "identity:user:u", "shell", "/bin/bash", "", true},
		{"a home cleared is a real change", "identity:user:u", "home", "/home/u", "", true},
		{"a group emptied is a real change", "identity:group:sudo", "members", "alice", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := model.Attrs{tt.attr: tt.from}
			after := model.Attrs{tt.attr: tt.to}
			if got := changed(tt.key, before, after, tt.attr); got != tt.wantChanged {
				t.Errorf("changed = %v, want %v", got, tt.wantChanged)
			}
		})
	}
}

// TestChangedAttrs_IsSortedAndDeduplicated keeps the differ's output
// independent of map iteration order at its lowest level.
func TestChangedAttrs_IsSortedAndDeduplicated(t *testing.T) {
	key := model.ItemKey("identity:user:u")
	before := model.Attrs{"uid": "1", "gid": "1", "home": "/a", "shell": "/bin/bash"}
	after := model.Attrs{"uid": "2", "gid": "2", "home": "/b", "shell": "/bin/bash"}

	diffs, unknown := changedAttrs(key, before, after)
	want := []string{"gid", "home", "uid"}
	if len(diffs) != len(want) {
		t.Fatalf("diffs = %v, want %v", diffs, want)
	}
	for i := range want {
		if diffs[i] != want[i] {
			t.Fatalf("diffs = %v, want %v", diffs, want)
		}
	}
	if len(unknown) != 0 {
		t.Errorf("unknown = %v, want none", unknown)
	}
}
