package revert

import (
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/config"
)

// TestPathGuardRefusesTraversalSymlinkAndOutsideAllowlist is the test
// for ADR-0001's threat A2.
//
// The store is a root-write amplifier: an attacker who plants a path in
// a stored change and waits for an operator to run revert has arranged
// for root to write wherever that path points. Every case below is a
// way of pointing it somewhere it should not go.
func TestPathGuardRefusesTraversalSymlinkAndOutsideAllowlist(t *testing.T) {
	configs, err := newConfigsDomain(config.Configs{})
	if err != nil {
		t.Fatalf("newConfigsDomain: %v", err)
	}

	cases := []struct {
		name    string
		path    string
		domain  domain
		setup   func(h *fakeHost)
		wantErr error
	}{
		{
			name: "a traversal out of the watched set",
			path: "/etc/nginx/../../root/.ssh/authorized_keys", domain: configs,
			wantErr: ErrUnsafePath,
		},
		{
			name: "a relative path", path: "etc/nginx/nginx.conf", domain: configs,
			wantErr: ErrUnsafePath,
		},
		{
			name: "a doubled separator", path: "/etc//nginx/nginx.conf", domain: configs,
			wantErr: ErrUnsafePath,
		},
		{
			name: "a path rewind never watched", path: "/etc/shadow", domain: configs,
			wantErr: ErrOutsideDomain,
		},
		{
			name: "the target itself is a symbolic link",
			path: "/etc/nginx/nginx.conf", domain: configs,
			setup:   func(h *fakeHost) { h.links["/etc/nginx/nginx.conf"] = true },
			wantErr: ErrUnsafePath,
		},
		{
			name: "a symbolic link somewhere in the ancestry",
			path: "/etc/nginx/sites-enabled/default", domain: configs,
			setup: func(h *fakeHost) {
				h.withFile("/etc/nginx/sites-enabled/default", "x", 0o644)
				h.links["/etc/nginx/sites-enabled"] = true
			},
			wantErr: ErrUnsafePath,
		},
		{
			name: "a sudo drop-in name containing a separator",
			path: "/etc/sudoers.d/a/b", domain: sudoersDomain{},
			wantErr: ErrOutsideDomain,
		},
		{
			name: "a cron drop-in outside /etc/cron.d",
			path: "/etc/cron.daily/backup", domain: cronDomain{},
			wantErr: ErrOutsideDomain,
		},
		{
			name: "an authorized_keys file in someone else's home",
			path: "/home/other/.ssh/authorized_keys", domain: authorizedKeysDomain{home: "/home/deploy"},
			wantErr: ErrOutsideDomain,
		},
		{
			name: "an authorized_keys domain rooted at /",
			path: "/.ssh/authorized_keys", domain: authorizedKeysDomain{home: "/"},
			wantErr: ErrOutsideDomain,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeHost(t)
			if tc.setup != nil {
				tc.setup(h)
			}
			err := guardPath(h, tc.path, tc.domain)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("guardPath(%q) = %v, want %v", tc.path, err, tc.wantErr)
			}
		})
	}
}

// TestPathGuardAllowsTheOrdinaryCase is the negative control. Without
// it the guard would be satisfiable by refusing everything — the way a
// security check rots into one that protects nothing while passing
// forever.
func TestPathGuardAllowsTheOrdinaryCase(t *testing.T) {
	configs, err := newConfigsDomain(config.Configs{})
	if err != nil {
		t.Fatalf("newConfigsDomain: %v", err)
	}
	cases := []struct {
		path   string
		domain domain
	}{
		{"/etc/nginx/nginx.conf", configs},
		{"/etc/ssh/sshd_config", configs},
		{"/etc/hosts", configs},
		{"/etc/sudoers", sudoersDomain{}},
		{"/etc/sudoers.d/app", sudoersDomain{}},
		{"/etc/crontab", cronDomain{}},
		{"/etc/cron.d/backup", cronDomain{}},
		{"/root/.ssh/authorized_keys", authorizedKeysDomain{home: "/root"}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			h := newFakeHost(t).withFile(tc.path, "content", 0o644)
			if err := guardPath(h, tc.path, tc.domain); err != nil {
				t.Fatalf("guardPath(%q) refused an ordinary path: %v", tc.path, err)
			}
		})
	}
}

// TestConfigsDomainHonoursDenyRules proves an operator's deny rule
// stops a write, not just a read. A boundary that only held on the way
// in would leave revert writing to a path its owner told rewind to
// leave alone.
func TestConfigsDomainHonoursDenyRules(t *testing.T) {
	d, err := newConfigsDomain(config.Configs{Deny: []string{"/etc/nginx/secret.conf"}})
	if err != nil {
		t.Fatalf("newConfigsDomain: %v", err)
	}
	if d.allows("/etc/nginx/secret.conf") {
		t.Fatal("a denied path is still writable")
	}
	if !d.allows("/etc/nginx/nginx.conf") {
		t.Fatal("the deny rule swallowed the rest of the watched set")
	}
}
