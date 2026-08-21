package diff

import (
	"sort"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// scenario is a concrete before/after pair that must produce a given
// ChangeKind.
type scenario struct {
	facet         model.FacetKind
	before, after []model.Item
}

// reachable maps every declared ChangeKind to a scenario that emits it.
//
// This is the gate that actually protects the taxonomy. The build
// plan's stated exit criterion is "100% branch coverage of the severity
// table", and `go tool cover` cannot express that: Go measures
// statements, so model.Resolve reports 100% after two test cases while
// fifty-odd table rows go untouched. What matters is that every kind
// the table declares is a kind something can emit — a kind nothing can
// produce is dead weight that will never be narrated, never be
// reverted, and never be noticed.
//
// It is also the check that catches the specific mistake of declaring
// a kind for a transition the collectors cannot observe. An early draft
// of this taxonomy had a firewall.disabled; there is no combination of
// items that produces one, because `ufw status numbered` on a disabled
// firewall reports no numbered rules and looks exactly like a flush.
// This test is why it is not in the table.
var reachable = map[model.ChangeKind]scenario{}

func port(key, addr, class, process string) model.Item {
	return item(key, "proto", "tcp", "address", addr, "port", "6379", "bind_class", class, "process", process)
}

func unitItem(name, load, active, sub, enabled string) model.Item {
	return item("unit:"+name, "load", load, "active", active, "sub", sub, "enabled", enabled)
}

func dpkgItem(version, status string) model.Item {
	return item("pkg:dpkg:nginx", "source", "dpkg", "version", version, "status", status)
}

func configItem(path string, kv ...string) model.Item {
	base := []string{"type", "file", "mode", "0644", "uid", "0", "gid", "0", "size", "100",
		model.AttrSHA256, "aaa", model.AttrStorage, model.StorageContent,
		model.AttrStoredSHA256, "aaa", model.AttrRedactedLines, "0"}
	return item("config:file:"+path, append(base, kv...)...)
}

func userItem(uid, gid, home, shell string) model.Item {
	return item("identity:user:deploy", "uid", uid, "gid", gid, "home", home, "shell", shell)
}

func init() {
	set := func(kind model.ChangeKind, s scenario) { reachable[kind] = s }
	none := []model.Item{}

	// Ports.
	pubPort := port("port:tcp:0.0.0.0:6379", "0.0.0.0", "public", "redis-server")
	set(model.KindPortOpenedPublic, scenario{model.FacetPorts, none, []model.Item{pubPort}})
	set(model.KindPortOpenedPrivate, scenario{model.FacetPorts, none,
		[]model.Item{port("port:tcp:10.0.0.2:6379", "10.0.0.2", "private", "redis-server")}})
	set(model.KindPortOpenedLoopback, scenario{model.FacetPorts, none,
		[]model.Item{port("port:tcp:127.0.0.1:6379", "127.0.0.1", "loopback", "redis-server")}})
	set(model.KindPortClosed, scenario{model.FacetPorts, []model.Item{pubPort}, none})
	set(model.KindPortProcessChanged, scenario{model.FacetPorts,
		[]model.Item{pubPort},
		[]model.Item{port("port:tcp:0.0.0.0:6379", "0.0.0.0", "public", "python3")}})

	// Services.
	running := unitItem("nginx.service", "loaded", "active", "running", "enabled")
	stopped := unitItem("nginx.service", "loaded", "inactive", "dead", "enabled")
	set(model.KindServiceAdded, scenario{model.FacetServices, none, []model.Item{running}})
	set(model.KindServiceRemoved, scenario{model.FacetServices, []model.Item{running}, none})
	set(model.KindServiceStarted, scenario{model.FacetServices, []model.Item{stopped}, []model.Item{running}})
	set(model.KindServiceStopped, scenario{model.FacetServices, []model.Item{running}, []model.Item{stopped}})
	set(model.KindServiceFailed, scenario{model.FacetServices, []model.Item{running},
		[]model.Item{unitItem("nginx.service", "loaded", "failed", "failed", "enabled")}})
	set(model.KindServiceEnabled, scenario{model.FacetServices,
		[]model.Item{unitItem("nginx.service", "loaded", "active", "running", "disabled")}, []model.Item{running}})
	set(model.KindServiceDisabled, scenario{model.FacetServices, []model.Item{running},
		[]model.Item{unitItem("nginx.service", "loaded", "active", "running", "disabled")}})
	set(model.KindServiceMasked, scenario{model.FacetServices, []model.Item{stopped},
		[]model.Item{unitItem("nginx.service", "masked", "inactive", "dead", "masked")}})
	set(model.KindServiceUnmasked, scenario{model.FacetServices,
		[]model.Item{unitItem("nginx.service", "masked", "inactive", "dead", "masked")}, []model.Item{stopped}})
	set(model.KindServiceEnablementChanged, scenario{model.FacetServices,
		[]model.Item{unitItem("nginx.service", "loaded", "active", "running", "static")},
		[]model.Item{unitItem("nginx.service", "loaded", "active", "running", "generated")}})
	set(model.KindServiceUnitChanged, scenario{model.FacetServices, []model.Item{stopped},
		[]model.Item{unitItem("nginx.service", "not-found", "inactive", "dead", "enabled")}})

	// Packages.
	const installed = "install ok installed"
	set(model.KindPackageInstalled, scenario{model.FacetPackages, none, []model.Item{dpkgItem("1.22.1-9", installed)}})
	set(model.KindPackageRemoved, scenario{model.FacetPackages, []model.Item{dpkgItem("1.22.1-9", installed)}, none})
	set(model.KindPackageUpgraded, scenario{model.FacetPackages,
		[]model.Item{dpkgItem("1.22.1-9", installed)}, []model.Item{dpkgItem("1.24.0-1", installed)}})
	set(model.KindPackageDowngraded, scenario{model.FacetPackages,
		[]model.Item{dpkgItem("1.24.0-1", installed)}, []model.Item{dpkgItem("1.22.1-9", installed)}})
	set(model.KindPackageStatusChanged, scenario{model.FacetPackages,
		[]model.Item{dpkgItem("1.22.1-9", installed)}, []model.Item{dpkgItem("1.22.1-9", "hold ok installed")}})
	set(model.KindPackageVersionChanged, scenario{model.FacetPackages,
		[]model.Item{item("pkg:flatpak:app", "source", "flatpak", "version", "118.0", "branch", "stable", "origin", "flathub")},
		[]model.Item{item("pkg:flatpak:app", "source", "flatpak", "version", "119.0", "branch", "stable", "origin", "flathub")}})

	// Configs.
	conf := configItem("/etc/nginx/nginx.conf")
	set(model.KindConfigCreated, scenario{model.FacetConfigs, none, []model.Item{conf}})
	set(model.KindConfigDeleted, scenario{model.FacetConfigs, []model.Item{conf}, none})
	set(model.KindConfigModified, scenario{model.FacetConfigs, []model.Item{conf},
		[]model.Item{configItem("/etc/nginx/nginx.conf", model.AttrSHA256, "bbb", model.AttrStoredSHA256, "bbb")}})
	set(model.KindConfigPermissionsChanged, scenario{model.FacetConfigs, []model.Item{conf},
		[]model.Item{configItem("/etc/nginx/nginx.conf", "mode", "0600")}})
	set(model.KindConfigTypeChanged, scenario{model.FacetConfigs, []model.Item{conf},
		[]model.Item{item("config:file:/etc/nginx/nginx.conf", "type", "symlink", "mode", "0777", "uid", "0", "gid", "0",
			"size", "20", model.AttrSHA256, "", model.AttrStorage, model.StorageNone, "target", "/root/.ssh/id_rsa")}})
	link := func(target string) model.Item {
		return item("config:file:/etc/nginx/link", "type", "symlink", "mode", "0777", "uid", "0", "gid", "0",
			"size", "10", model.AttrSHA256, "", model.AttrStorage, model.StorageNone, "target", target)
	}
	set(model.KindConfigSymlinkTargetChange, scenario{model.FacetConfigs, []model.Item{link("/etc/a")}, []model.Item{link("/etc/b")}})

	// Secrets.
	secret := func(hash string) model.Item {
		return item("config:secret:/etc/app.env:DB_PASSWORD", "path", "/etc/app.env", "key", "DB_PASSWORD",
			"value_sha256", hash, "occurrences", "1")
	}
	set(model.KindSecretKeyAdded, scenario{model.FacetConfigs, none, []model.Item{secret("abc")}})
	set(model.KindSecretKeyRemoved, scenario{model.FacetConfigs, []model.Item{secret("abc")}, none})
	set(model.KindSecretValueChanged, scenario{model.FacetConfigs, []model.Item{secret("abc")}, []model.Item{secret("def")}})

	// Firewall.
	backend := func(b string) model.Item { return item("fw:backend", "backend", b) }
	set(model.KindFirewallRuleAdded, scenario{model.FacetFirewall,
		[]model.Item{backend("ufw")}, []model.Item{backend("ufw"), ufwRule("1", "22/tcp ALLOW IN Anywhere")}})
	set(model.KindFirewallRuleRemoved, scenario{model.FacetFirewall,
		[]model.Item{backend("ufw"), ufwRule("1", "22/tcp ALLOW IN Anywhere"), ufwRule("2", "80/tcp ALLOW IN Anywhere")},
		[]model.Item{backend("ufw"), ufwRule("1", "80/tcp ALLOW IN Anywhere")}})
	set(model.KindFirewallRulesReordered, scenario{model.FacetFirewall,
		[]model.Item{backend("ufw"), ufwRule("1", "22/tcp DENY IN Anywhere"), ufwRule("2", "22/tcp ALLOW IN Anywhere")},
		[]model.Item{backend("ufw"), ufwRule("1", "22/tcp ALLOW IN Anywhere"), ufwRule("2", "22/tcp DENY IN Anywhere")}})
	set(model.KindFirewallBackendChanged, scenario{model.FacetFirewall,
		[]model.Item{backend("iptables")}, []model.Item{backend("nft")}})
	set(model.KindFirewallFlushed, scenario{model.FacetFirewall,
		[]model.Item{backend("ufw"), ufwRule("1", "22/tcp ALLOW IN Anywhere")}, []model.Item{backend("ufw")}})
	fwPolicy := func(p string) model.Item {
		return item("fw:policy:nft:inet/filter:input", "table", "inet/filter", "chain", "input", "policy", p)
	}
	set(model.KindFirewallPolicyChanged, scenario{model.FacetFirewall,
		[]model.Item{backend("nft"), fwPolicy("drop")},
		[]model.Item{backend("nft"), fwPolicy("accept")}})
	rawItem := func(raw string) model.Item { return item("fw:raw:ufw", "backend", "ufw", "raw", raw) }
	set(model.KindFirewallRulesetChanged, scenario{model.FacetFirewall,
		[]model.Item{backend("ufw"), rawItem("Status: inactive\n")},
		[]model.Item{backend("ufw"), rawItem("Status: active\n")}})

	// Cron.
	cronJob := func(idx, command string) model.Item {
		return item("cron:system:/etc/crontab:"+idx, "file", "/etc/crontab",
			"schedule", "17 * * * *", "command", command, "user", "root")
	}
	set(model.KindCronAdded, scenario{model.FacetCron, none, []model.Item{cronJob("0", "/a.sh")}})
	set(model.KindCronRemoved, scenario{model.FacetCron, []model.Item{cronJob("0", "/a.sh")}, none})
	set(model.KindCronModified, scenario{model.FacetCron, []model.Item{cronJob("0", "/a.sh")}, []model.Item{cronJob("0", "/b.sh")}})

	// Identity.
	login := userItem("1001", "1001", "/home/deploy", "/bin/bash")
	system := userItem("998", "998", "/nonexistent", "/usr/sbin/nologin")
	set(model.KindIdentityUserAdded, scenario{model.FacetIdentity, none, []model.Item{login}})
	set(model.KindIdentitySystemUserAdded, scenario{model.FacetIdentity, none, []model.Item{system}})
	set(model.KindIdentityUserRemoved, scenario{model.FacetIdentity, []model.Item{login}, none})
	set(model.KindIdentityUIDChanged, scenario{model.FacetIdentity, []model.Item{login},
		[]model.Item{userItem("0", "1001", "/home/deploy", "/bin/bash")}})
	set(model.KindIdentityGIDChanged, scenario{model.FacetIdentity, []model.Item{login},
		[]model.Item{userItem("1001", "27", "/home/deploy", "/bin/bash")}})
	set(model.KindIdentityHomeChanged, scenario{model.FacetIdentity, []model.Item{login},
		[]model.Item{userItem("1001", "1001", "/srv/deploy", "/bin/bash")}})
	set(model.KindIdentityShellChanged, scenario{model.FacetIdentity, []model.Item{login},
		[]model.Item{userItem("1001", "1001", "/home/deploy", "/bin/zsh")}})
	set(model.KindIdentityLoginEnabled, scenario{model.FacetIdentity, []model.Item{system},
		[]model.Item{userItem("998", "998", "/nonexistent", "/bin/bash")}})
	set(model.KindIdentityLoginDisabled, scenario{model.FacetIdentity, []model.Item{login},
		[]model.Item{userItem("1001", "1001", "/home/deploy", "/bin/false")}})
	group := func(name, gid, members string) model.Item {
		return item("identity:group:"+name, "gid", gid, "members", members)
	}
	set(model.KindIdentityGroupAdded, scenario{model.FacetIdentity, none, []model.Item{group("staff", "50", "alice")}})
	set(model.KindIdentityGroupRemoved, scenario{model.FacetIdentity, []model.Item{group("staff", "50", "alice")}, none})
	set(model.KindIdentityGroupMembersChanged, scenario{model.FacetIdentity,
		[]model.Item{group("staff", "50", "alice")}, []model.Item{group("staff", "50", "alice,bob")}})
	set(model.KindIdentityGroupGIDChanged, scenario{model.FacetIdentity,
		[]model.Item{group("staff", "50", "alice")}, []model.Item{group("staff", "51", "alice")}})
	sudoers := func(hash string) model.Item {
		return item("identity:sudoers:/etc/sudoers.d/app", model.AttrStorage, model.StorageContent,
			model.AttrRedactedLines, "0", "sha256", hash, "content", "deploy ALL=(ALL) NOPASSWD: ALL")
	}
	set(model.KindIdentitySudoerAdded, scenario{model.FacetIdentity, none, []model.Item{sudoers("aaa")}})
	set(model.KindIdentitySudoerRemoved, scenario{model.FacetIdentity, []model.Item{sudoers("aaa")}, none})
	set(model.KindIdentitySudoerModified, scenario{model.FacetIdentity, []model.Item{sudoers("aaa")}, []model.Item{sudoers("bbb")}})
	sshKey := item("identity:sshkey:alice:ssh-ed25519:SHA256:abc", "user", "alice",
		"keytype", "ssh-ed25519", "fingerprint", "SHA256:abc")
	set(model.KindIdentitySSHKeyAdded, scenario{model.FacetIdentity, none, []model.Item{sshKey}})
	set(model.KindIdentitySSHKeyRemoved, scenario{model.FacetIdentity, []model.Item{sshKey}, none})
}

// TestEveryKindIsReachable drives a real diff for every declared kind
// and asserts that kind comes out.
func TestEveryKindIsReachable(t *testing.T) {
	kinds := make([]model.ChangeKind, 0, len(model.Kinds))
	for k := range model.Kinds {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })

	for _, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			sc, ok := reachable[kind]
			if !ok {
				t.Fatalf("no scenario produces %q; either it is unreachable and should not be in the table, or this registry is out of date", kind)
			}
			changes := diffFacets(t, facet(t, sc.facet, sc.before...), facet(t, sc.facet, sc.after...))
			for _, c := range changes {
				if c.Kind == kind {
					return
				}
			}
			t.Fatalf("scenario produced %v, which does not include %q", kindsOf(changes), kind)
		})
	}
}

// TestReachabilityRegistryMatchesTheTable stops the registry drifting
// the other way: a scenario for a kind nobody declares.
func TestReachabilityRegistryMatchesTheTable(t *testing.T) {
	for kind := range reachable {
		if _, ok := model.Kinds[kind]; !ok {
			t.Errorf("the registry has a scenario for %q, which is not a declared ChangeKind", kind)
		}
	}
	if len(reachable) != len(model.Kinds) {
		t.Errorf("the registry covers %d kinds, the table declares %d", len(reachable), len(model.Kinds))
	}
}
