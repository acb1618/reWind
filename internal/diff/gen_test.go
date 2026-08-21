package diff

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// The corpus generator for the property tests.
//
// Hand-rolled and stdlib-only on purpose: this repo has no test
// dependencies and the non-negotiables include a deliberately minimal
// dependency surface. math/rand/v2's PCG source is explicitly seeded,
// so every failure is reproducible from the seed the test prints.

type gen struct {
	r *rand.Rand
}

func newGen(seed uint64) *gen {
	return &gen{r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
}

func (g *gen) intn(n int) int { return g.r.IntN(n) }

func (g *gen) pick(options ...string) string { return options[g.intn(len(options))] }

func (g *gen) chance(percent int) bool { return g.intn(100) < percent }

// genFacetKinds is the set the generator builds items for. Facets are
// generated with realistic key shapes and attribute vocabularies —
// generating arbitrary strings would test a differ nobody ships.
var genFacetKinds = []model.FacetKind{
	model.FacetPorts, model.FacetServices, model.FacetPackages,
	model.FacetConfigs, model.FacetFirewall, model.FacetCron, model.FacetIdentity,
}

// replayableFacetKinds are the facets whose ItemKey is an identity, and
// therefore the facets Apply's item-keyed replay models.
//
// Firewall and cron are excluded, and the reason is a real property of
// those facets rather than a gap in the tests. Their keys encode a
// position — "fw:ufw:3", "cron:system:/etc/crontab:0" — so the key set
// is not preserved across a change: inserting a job shifts every key
// below it, and an "added" job can land on a key some other job used
// to hold. Item-keyed replay is not the right model for them, and
// pretending otherwise would make Apply's contract quietly false.
//
// Their changes are still correct and still revertible; the revert is
// by content, rewriting the crontab or issuing `ufw delete`, which is
// Step 9's mechanism rather than this replay. Firewall additionally
// collapses rule churn into one facet-level change on purpose, which
// is lossy by design. Both facets are covered directly by their own
// tests and by the diff-of-identical-snapshots property, which runs
// over every facet.
var replayableFacetKinds = []model.FacetKind{
	model.FacetPorts, model.FacetServices, model.FacetPackages,
	model.FacetConfigs, model.FacetIdentity,
}

// genSnapshot builds a snapshot over the given facet kinds.
func (g *gen) genSnapshot(t *testing.T, kinds []model.FacetKind, allowDegraded bool) model.Snapshot {
	t.Helper()

	facets := make([]model.Facet, 0, len(kinds))
	for _, kind := range kinds {
		status := model.FacetOK
		if allowDegraded {
			switch {
			case g.chance(10):
				status = model.FacetDegraded
			case g.chance(5):
				status = model.FacetUnavailable
			}
		}
		items := g.genItems(kind, 1+g.intn(12))
		facets = append(facets, facetWithStatus(t, kind, status, items...))
	}
	return snap(t, facets...)
}

// genItems builds up to n distinct items for a facet.
func (g *gen) genItems(kind model.FacetKind, n int) []model.Item {
	byKey := map[model.ItemKey]model.Item{}
	for i := 0; i < n; i++ {
		it := g.genItem(kind, i)
		byKey[it.Key] = it
	}
	items := make([]model.Item, 0, len(byKey))
	for _, it := range byKey {
		items = append(items, it)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	return items
}

func (g *gen) genItem(kind model.FacetKind, i int) model.Item {
	switch kind {
	case model.FacetPorts:
		addr := g.pick("0.0.0.0", "::", "127.0.0.1", "192.168.1.5", "10.0.0.2")
		proto := g.pick("tcp", "udp")
		port := fmt.Sprintf("%d", 1000+g.intn(9000))
		return item(fmt.Sprintf("port:%s:%s:%s", proto, addr, port),
			"proto", proto, "address", addr, "port", port,
			"bind_class", bindClass(addr),
			// "" is a real value here: ss without privilege reports no
			// process, and the differ must not read that as a change.
			"process", g.pick("sshd", "nginx", "redis-server", "postgres", ""))

	case model.FacetServices:
		return item(fmt.Sprintf("unit:svc%d.service", i),
			"load", g.pick("loaded", "not-found", "masked", ""),
			"active", g.pick("active", "inactive", "failed", "activating", ""),
			"sub", g.pick("running", "dead", "exited", "auto-restart"),
			"enabled", g.pick("enabled", "disabled", "static", "masked", "generated", ""))

	case model.FacetPackages:
		source := g.pick("dpkg", "snap", "flatpak")
		switch source {
		case "snap":
			return item(fmt.Sprintf("pkg:snap:pkg%d", i), "source", "snap",
				"version", fmt.Sprintf("2023%02d%02d", 1+g.intn(12), 1+g.intn(28)),
				"revision", fmt.Sprintf("%d", 1000+g.intn(2000)))
		case "flatpak":
			return item(fmt.Sprintf("pkg:flatpak:app%d", i), "source", "flatpak",
				"version", g.genVersion(), "branch", g.pick("stable", "beta"),
				"origin", g.pick("flathub", "local"))
		default:
			return item(fmt.Sprintf("pkg:dpkg:pkg%d", i), "source", "dpkg",
				"version", g.genVersion(),
				"status", g.pick("install ok installed", "deinstall ok config-files", "hold ok installed"))
		}

	case model.FacetConfigs:
		if g.chance(25) {
			return item(fmt.Sprintf("config:secret:/etc/app%d.env:KEY%d", i, i),
				"path", fmt.Sprintf("/etc/app%d.env", i), "key", fmt.Sprintf("KEY%d", i),
				"value_sha256", g.genHash(), "occurrences", fmt.Sprintf("%d", 1+g.intn(3)))
		}
		typ := g.pick("file", "file", "file", "symlink")
		attrs := []string{
			"type", typ,
			"mode", g.pick("0644", "0600", "0755", "0777"),
			"uid", g.pick("0", "33", "1000"),
			"gid", g.pick("0", "33", "1000"),
			"size", fmt.Sprintf("%d", 10+g.intn(9000)),
		}
		if typ == "symlink" {
			attrs = append(attrs, model.AttrSHA256, "", model.AttrStorage, model.StorageNone,
				"reason", "not_regular", "target", g.pick("/etc/a", "/etc/b", "/root/.ssh/id_rsa"))
		} else if g.chance(30) {
			// Metadata-only: no hash, so size is the only content
			// evidence left.
			attrs = append(attrs, model.AttrSHA256, "", model.AttrStorage, model.StorageMetadata,
				"reason", g.pick("oversize", "unreadable", "secret_name", "budget"))
		} else {
			h := g.genHash()
			attrs = append(attrs, model.AttrSHA256, h, model.AttrStorage, model.StorageContent,
				model.AttrStoredSHA256, h, model.AttrRedactedLines, g.pick("0", "0", "2"))
		}
		return item(fmt.Sprintf("config:file:/etc/app%d/conf%d", i%3, i), attrs...)

	case model.FacetFirewall:
		switch {
		case i == 0:
			return item("fw:backend", "backend", g.pick("ufw", "nft", "iptables"))
		case g.chance(15):
			return item("fw:raw:ufw", "backend", "ufw", "raw", g.pick("Status: inactive\n", "Status: active\n"))
		default:
			return item(fmt.Sprintf("fw:ufw:%d", i), "rule", fmt.Sprintf("%d/tcp %s IN Anywhere",
				1000+g.intn(9000), g.pick("ALLOW", "DENY")))
		}

	case model.FacetCron:
		switch g.intn(3) {
		case 0:
			return item(fmt.Sprintf("cron:timer:t%d.timer", i), "activates", fmt.Sprintf("t%d.service", i))
		case 1:
			return item(fmt.Sprintf("cron:periodic:%s:job%d", g.pick("hourly", "daily", "weekly"), i),
				"period", g.pick("hourly", "daily", "weekly"), "name", fmt.Sprintf("job%d", i))
		default:
			return item(fmt.Sprintf("cron:system:/etc/cron.d/f%d:%d", i%2, i), "file", fmt.Sprintf("/etc/cron.d/f%d", i%2),
				"schedule", g.pick("17 * * * *", "@reboot", "0 3 * * *"),
				"command", fmt.Sprintf("/usr/local/bin/job%d.sh", g.intn(50)),
				"user", g.pick("root", "www-data", "deploy"))
		}

	case model.FacetIdentity:
		switch g.intn(4) {
		case 0:
			return item(fmt.Sprintf("identity:user:u%d", i),
				"uid", fmt.Sprintf("%d", g.intn(2000)), "gid", fmt.Sprintf("%d", g.intn(2000)),
				"home", g.pick("/home/u", "/nonexistent", "/srv/u"),
				"shell", g.pick("/bin/bash", "/usr/sbin/nologin", "/bin/false", "/bin/zsh", ""))
		case 1:
			return item(fmt.Sprintf("identity:group:g%d", i),
				"gid", fmt.Sprintf("%d", g.intn(2000)),
				"members", g.pick("", "alice", "alice,bob", "bob,carol"))
		case 2:
			return item(fmt.Sprintf("identity:sudoers:/etc/sudoers.d/file%d", i),
				model.AttrStorage, g.pick(model.StorageContent, model.StorageMetadata),
				model.AttrRedactedLines, g.pick("0", "1"), "sha256", g.genHash(),
				"content", fmt.Sprintf("u%d ALL=(ALL) NOPASSWD: ALL", i))
		default:
			fp := "SHA256:" + g.genHash()[:16]
			return item(fmt.Sprintf("identity:sshkey:u%d:ssh-ed25519:%s", i, fp),
				"user", fmt.Sprintf("u%d", i), "keytype", "ssh-ed25519", "fingerprint", fp)
		}
	}
	panic("unreachable: unknown facet kind in the generator")
}

// perturb returns a copy of an item with one comparable attribute
// moved to another plausible value from the same domain.
//
// It edits an existing item rather than generating a fresh one and
// stealing its key, because a great many attributes are derived from
// the ItemKey — a ports item's address, a package's source, a config
// item's path. Regenerating them independently produces items that
// could not exist on a real machine, and a differ tested only against
// impossible input is not tested at all. Key-derived attributes are
// skipped here for the same reason: the significance table already
// knows which ones they are.
func (g *gen) perturb(before model.Item) model.Item {
	next := item(string(before.Key))
	for k, v := range before.Attrs {
		next.Attrs[k] = v
	}

	candidates := make([]string, 0, len(before.Attrs))
	for k := range before.Attrs {
		if class, _ := classOf(before.Key, k); class != attrIgnored {
			candidates = append(candidates, k)
		}
	}
	if len(candidates) == 0 {
		return next
	}
	sort.Strings(candidates)

	attr := candidates[g.intn(len(candidates))]
	next.Attrs[attr] = g.valueFor(attr, before.Attrs[attr])
	// A config file's stored hash follows its real one, so the pair
	// stays coherent the way the collector would have written it. The
	// prefix guard matters: sudoers items also carry sha256 and
	// storage, and without it this would graft a stored_sha256 onto an
	// item that has no such attribute in production.
	if attr == model.AttrSHA256 &&
		strings.HasPrefix(string(before.Key), model.ConfigFileItemPrefix) &&
		next.Attrs[model.AttrStorage] == model.StorageContent {
		next.Attrs[model.AttrStoredSHA256] = next.Attrs[attr]
	}
	return next
}

// valueFor picks a new value for an attribute from the same domain the
// collectors draw from, avoiding the value it already had.
func (g *gen) valueFor(attr, current string) string {
	var domain []string
	switch attr {
	case "process":
		domain = []string{"sshd", "nginx", "redis-server", "postgres", ""}
	case "load":
		domain = []string{"loaded", "not-found", "masked", ""}
	case "active":
		domain = []string{"active", "inactive", "failed", "activating", ""}
	case "sub":
		domain = []string{"running", "dead", "exited", "auto-restart"}
	case "enabled":
		domain = []string{"enabled", "disabled", "static", "masked", "generated", ""}
	case "version":
		return g.genVersion()
	case "status":
		domain = []string{"install ok installed", "deinstall ok config-files", "hold ok installed"}
	case "revision":
		return fmt.Sprintf("%d", 1000+g.intn(2000))
	case "branch":
		domain = []string{"stable", "beta"}
	case "origin":
		domain = []string{"flathub", "local"}
	case "type":
		domain = []string{"file", "symlink", "fifo"}
	case "mode":
		domain = []string{"0644", "0600", "0755", "0777"}
	case "uid", "gid":
		return fmt.Sprintf("%d", g.intn(2000))
	case "size":
		return fmt.Sprintf("%d", 10+g.intn(9000))
	case model.AttrSHA256, model.AttrStoredSHA256, "value_sha256":
		return g.genHash()
	case "target":
		domain = []string{"/etc/a", "/etc/b", "/root/.ssh/id_rsa"}
	case model.AttrStorage:
		domain = []string{model.StorageContent, model.StorageMetadata, model.StorageNone}
	case model.AttrRedactedLines:
		domain = []string{"0", "1", "5"}
	case "reason":
		domain = []string{"oversize", "unreadable", "secret_name", "budget"}
	case "occurrences":
		domain = []string{"1", "2", "3"}
	case "rule":
		return fmt.Sprintf("%d/tcp %s IN Anywhere", 1000+g.intn(9000), g.pick("ALLOW", "DENY"))
	case "backend":
		domain = []string{"ufw", "nft", "iptables"}
	case "raw":
		domain = []string{"Status: inactive\n", "Status: active\n"}
	case "schedule":
		domain = []string{"17 * * * *", "@reboot", "0 3 * * *"}
	case "command":
		return fmt.Sprintf("/usr/local/bin/job%d.sh", g.intn(50))
	case "user":
		domain = []string{"root", "www-data", "deploy"}
	case "activates":
		return fmt.Sprintf("t%d.service", g.intn(50))
	case "home":
		domain = []string{"/home/u", "/nonexistent", "/srv/u"}
	case "shell":
		domain = []string{"/bin/bash", "/usr/sbin/nologin", "/bin/false", "/bin/zsh", ""}
	case "members":
		domain = []string{"", "alice", "alice,bob", "bob,carol"}
	case "content":
		return fmt.Sprintf("u%d ALL=(ALL) NOPASSWD: ALL", g.intn(50))
	default:
		return current + "-changed"
	}

	// Prefer a value different from the current one, so a "mutation"
	// is actually a mutation.
	for attempt := 0; attempt < 8; attempt++ {
		if v := domain[g.intn(len(domain))]; v != current {
			return v
		}
	}
	return current
}

func (g *gen) genVersion() string {
	v := fmt.Sprintf("%d.%d.%d", g.intn(4), g.intn(20), g.intn(20))
	if g.chance(15) {
		v = fmt.Sprintf("%d:%s", 1+g.intn(2), v)
	}
	if g.chance(20) {
		v += "~rc" + fmt.Sprintf("%d", 1+g.intn(3))
	}
	if g.chance(50) {
		v += fmt.Sprintf("-%d", 1+g.intn(9))
	}
	return v
}

func (g *gen) genHash() string {
	const hexDigits = "0123456789abcdef"
	b := make([]byte, 64)
	for i := range b {
		b[i] = hexDigits[g.intn(16)]
	}
	return string(b)
}

// bindClass mirrors the ports collector's classification, so generated
// items are internally consistent the way real ones are.
func bindClass(addr string) string {
	switch addr {
	case "0.0.0.0", "::", "*":
		return "public"
	case "127.0.0.1", "::1":
		return "loopback"
	default:
		return "private"
	}
}

// mutate derives an "after" snapshot from a "before" one.
//
// Every mutation is checked against the classifier before being kept:
// a candidate the differ would not report is discarded rather than
// applied. That is what lets the replay property assert exact
// equality — the corpus contains only transitions the differ claims to
// handle, which is precisely the set a revert engine would act on.
func (g *gen) mutate(t *testing.T, s model.Snapshot, kinds []model.FacetKind) model.Snapshot {
	t.Helper()

	facets := make([]model.Facet, 0, len(kinds))
	for _, kind := range kinds {
		f := s.Facets[kind]
		items := append([]model.Item(nil), f.Items...)
		c := classifiers[kind]

		var out []model.Item
		for _, before := range items {
			switch {
			case g.chance(10):
				// Delete it.
				continue
			case g.chance(20):
				candidate := g.perturb(before)
				if _, ok := c.classify(&before, &candidate); ok {
					out = append(out, candidate)
					continue
				}
				out = append(out, before)
			default:
				out = append(out, before)
			}
		}
		if g.chance(30) {
			out = append(out, g.genItem(kind, 100+g.intn(50)))
		}

		byKey := map[model.ItemKey]model.Item{}
		for _, it := range out {
			byKey[it.Key] = it
		}
		dedup := make([]model.Item, 0, len(byKey))
		for _, it := range byKey {
			dedup = append(dedup, it)
		}
		facets = append(facets, facetWithStatus(t, kind, f.Status, dedup...))
	}

	next := snap(t, facets...)
	next.TakenAt = s.TakenAt.Add(time.Minute)
	return next
}
