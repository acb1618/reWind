package diff

import (
	"sort"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// attrClass says how one attribute participates in change detection.
// Three values rather than two, because "compared" and "ignored" do not
// cover the case that actually bites: an attribute whose empty value
// means "we did not observe this", where a transition into or out of
// empty is not evidence of anything.
type attrClass uint8

const (
	// attrSignificant is compared; any difference is a real change.
	attrSignificant attrClass = iota
	// attrIgnored is never compared. Two disjoint reasons, both noted
	// per rule below: the value is derived from the ItemKey and so
	// cannot differ for a fixed key, or it describes how rewind
	// observed the thing rather than the thing itself.
	attrIgnored
	// attrUnknownable is compared, but a difference where either side
	// is the empty string is suppressed. Empty means "not observed"
	// for these attributes specifically — it is emphatically NOT a
	// blanket rule, because empty is a legitimate value for a user's
	// shell, a user's home, and a group's member list.
	attrUnknownable
)

// attrRule declares one attribute's class for items whose key starts
// with keyPrefix. The longest matching prefix wins, so a rule for
// "config:secret:" overrides one for "config:".
type attrRule struct {
	keyPrefix string
	attr      string
	class     attrClass
}

// attrRules is the significance table. An attribute with no rule
// defaults to attrSignificant and is recorded in Report.UnknownAttrs:
// a collector that grows a new attribute becomes visible-but-flagged,
// never silently dropped.
var attrRules = []attrRule{
	// Ports. proto/address/port are literally parsed out of the key,
	// and bind_class is a pure function of address, so for a fixed
	// ports key the only attribute that can differ is process — which
	// is empty whenever `ss` ran without the privilege to attribute a
	// socket to a process. Comparing it naively would report every
	// open socket as changed the first time the daemon runs as root.
	{"port:", "proto", attrIgnored},
	{"port:", "address", attrIgnored},
	{"port:", "port", attrIgnored},
	{"port:", "bind_class", attrIgnored},
	{"port:", "process", attrUnknownable},

	// Services. All four are unknownable because the facet is a merge
	// of two systemctl calls and the collector backfills "" for any
	// attribute the failing call would have supplied. When
	// list-unit-files fails, every unit on the box gets enabled: "" —
	// the facet degrades, which suppresses deletions and nothing else,
	// so without this rule a one-sided failure reports a few hundred
	// spurious enablement changes.
	{"unit:", "load", attrUnknownable},
	{"unit:", "active", attrUnknownable},
	{"unit:", "enabled", attrUnknownable},
	// sub is systemd's implementation detail beneath active (running,
	// exited, dead, auto-restart). It flaps without the service's
	// state meaning anything different, and active carries the signal.
	{"unit:", "sub", attrIgnored},

	// Packages. source is key-derived.
	{"pkg:", "source", attrIgnored},
	{"pkg:", "version", attrSignificant},
	{"pkg:", "status", attrSignificant},
	{"pkg:", "revision", attrSignificant},
	{"pkg:", "branch", attrSignificant},
	{"pkg:", "origin", attrSignificant},

	// Firewall. table/chain are key-derived; backend is key-derived on
	// the raw item but is the whole point of the backend item.
	{"fw:backend", "backend", attrSignificant},
	{"fw:raw:", "backend", attrIgnored},
	{"fw:raw:", "raw", attrSignificant},
	// A chain's default policy is the whole content of a policy item;
	// its table and chain are key-derived like every other fw: item.
	{"fw:policy:", "policy", attrSignificant},
	{"fw:", "table", attrIgnored},
	{"fw:", "chain", attrIgnored},
	{"fw:", "rule", attrSignificant},

	// Cron. period/name/file are key-derived.
	{"cron:periodic:", "period", attrIgnored},
	{"cron:periodic:", "name", attrIgnored},
	{"cron:timer:", "activates", attrSignificant},
	{"cron:", "file", attrIgnored},
	{"cron:", "schedule", attrSignificant},
	{"cron:", "command", attrSignificant},
	{"cron:", "user", attrSignificant},

	// Identity. Note what is NOT unknownable here: an empty shell
	// means /bin/sh, an empty home is a real (bad) configuration, and
	// an empty member list is an empty group. Applying the services
	// rule here would silently stop reporting a user's shell being
	// cleared.
	{"identity:user:", "uid", attrSignificant},
	{"identity:user:", "gid", attrSignificant},
	{"identity:user:", "home", attrSignificant},
	{"identity:user:", "shell", attrSignificant},
	{"identity:group:", "gid", attrSignificant},
	{"identity:group:", "members", attrSignificant},
	// sha256 hashes the sudoers file's original, pre-redaction bytes,
	// so it strictly dominates content (which is post-redaction) and
	// the storage/reason/redacted_lines trio (which describe how we
	// handled it, not what it says).
	{"identity:sudoers:", "sha256", attrSignificant},
	{"identity:sudoers:", model.AttrStorage, attrIgnored},
	{"identity:sudoers:", "reason", attrIgnored},
	{"identity:sudoers:", model.AttrRedactedLines, attrIgnored},
	{"identity:sudoers:", "content", attrIgnored},
	// An SSH key's identity is its fingerprint, which is in the key.
	// Rotation is therefore always an add plus a remove, never a
	// modification, and no attribute here can ever differ.
	{"identity:sshkey:", "user", attrIgnored},
	{"identity:sshkey:", "keytype", attrIgnored},
	{"identity:sshkey:", "fingerprint", attrIgnored},

	// Configs. The observational quartet is the subtle one: storage
	// can flip content -> metadata purely because the facet's byte
	// budget ran out on this run, while the file is byte-identical.
	// Reporting that as config.modified would be a change rewind
	// invented about itself.
	{model.ConfigFileItemPrefix, "type", attrSignificant},
	{model.ConfigFileItemPrefix, "mode", attrSignificant},
	{model.ConfigFileItemPrefix, "uid", attrSignificant},
	{model.ConfigFileItemPrefix, "gid", attrSignificant},
	{model.ConfigFileItemPrefix, "target", attrSignificant},
	// size stays significant on purpose. For a regular file it moves
	// with sha256 so it costs nothing, and for an oversize or
	// unreadable file — where sha256 is "" on both sides and therefore
	// suppressed — it is the only evidence left that the file changed.
	{model.ConfigFileItemPrefix, "size", attrSignificant},
	{model.ConfigFileItemPrefix, model.AttrSHA256, attrUnknownable},
	{model.ConfigFileItemPrefix, model.AttrStorage, attrIgnored},
	{model.ConfigFileItemPrefix, "reason", attrIgnored},
	{model.ConfigFileItemPrefix, model.AttrRedactedLines, attrIgnored},
	{model.ConfigFileItemPrefix, model.AttrStoredSHA256, attrIgnored},
	{model.ConfigSecretItemPrefix, "path", attrIgnored},
	{model.ConfigSecretItemPrefix, "key", attrIgnored},
	{model.ConfigSecretItemPrefix, "value_sha256", attrSignificant},
	// ValueHash already folds every occurrence of the key in file
	// order, so occurrences carries no independent signal. Comparing
	// it would report secret.value_changed when a duplicate line was
	// added and no value changed.
	{model.ConfigSecretItemPrefix, "occurrences", attrIgnored},
}

// classOf returns the class declared for attr on an item with this
// key, using the longest matching key prefix. An attribute with no
// rule is significant, and the caller records it as unknown.
func classOf(key model.ItemKey, attr string) (attrClass, bool) {
	best := -1
	var class attrClass
	for _, r := range attrRules {
		if r.attr != attr || !strings.HasPrefix(string(key), r.keyPrefix) {
			continue
		}
		if len(r.keyPrefix) > best {
			best, class = len(r.keyPrefix), r.class
		}
	}
	if best < 0 {
		return attrSignificant, false
	}
	return class, true
}

// changed reports whether attr differs significantly between the two
// attribute sets for an item with this key. An unknownable attribute
// that is empty on either side never counts as changed.
func changed(key model.ItemKey, before, after model.Attrs, attr string) bool {
	class, _ := classOf(key, attr)
	if class == attrIgnored {
		return false
	}
	b, a := before[attr], after[attr]
	if b == a {
		return false
	}
	if class == attrUnknownable && (b == "" || a == "") {
		return false
	}
	return true
}

// changedAttrs returns every attribute that differs significantly
// between the two sets, plus every attribute name that had no rule.
// Both results are sorted, so a caller's behaviour cannot depend on
// map iteration order.
func changedAttrs(key model.ItemKey, before, after model.Attrs) (diffs, unknown []string) {
	seen := make(map[string]struct{}, len(before)+len(after))
	for _, set := range []model.Attrs{before, after} {
		for attr := range set {
			if _, ok := seen[attr]; ok {
				continue
			}
			seen[attr] = struct{}{}
			if _, known := classOf(key, attr); !known {
				unknown = append(unknown, attr)
			}
			if changed(key, before, after, attr) {
				diffs = append(diffs, attr)
			}
		}
	}
	sort.Strings(diffs)
	sort.Strings(unknown)
	return diffs, unknown
}

// anyChanged reports whether any attribute differs significantly.
func anyChanged(key model.ItemKey, before, after model.Attrs) bool {
	diffs, _ := changedAttrs(key, before, after)
	return len(diffs) > 0
}

// SignificantlyChanged reports whether two attribute sets differ in any
// way that counts as a real change for an item with this key.
//
// It exists for internal/revert's drift check, which must ask exactly
// the question the differ asks. Comparing every attribute instead would
// refuse a revert whenever an ignored attribute moved — a config item's
// storage flipping from content to metadata because the facet's byte
// budget ran out on one run, while the file is byte-identical. Refusing
// on that is rewind blocking itself over a change it invented about
// itself.
//
// The significance table is not duplicated for this: one table, two
// callers, so the two can never drift apart.
func SignificantlyChanged(key model.ItemKey, before, after model.Attrs) bool {
	return anyChanged(key, before, after)
}
