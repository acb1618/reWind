package model

import "fmt"

// This file is the taxonomy. It is the single place a ChangeKind is
// declared and the single place a severity or a reversibility is
// assigned. internal/diff decides which kind a transition is; nothing
// outside this package decides what that kind means.
//
// The set is append-only. A kind is never renamed, renumbered, or
// repurposed — stored narration goldens, an operator's muscle memory,
// and any --json consumer all depend on the string. Retiring one means
// marking it deprecated and leaving it in place.
//
// Every constant below must carry its explicit ChangeKind type: the
// completeness test AST-scans this package for exactly that shape and
// enforces a bijection with the Kinds table at the bottom.

// Ports. Every port kind is REFUSED, and the reason is worth stating
// once: rewind reverts configuration, not runtime consequences. There
// is no such thing as "closing a port" — you stop or reconfigure the
// process that holds the socket. The actionable revert lives in the
// services or firewall facet, and narration renders manual
// instructions instead of pretending otherwise.
const (
	KindPortOpenedPublic   ChangeKind = "port.opened.public"
	KindPortOpenedPrivate  ChangeKind = "port.opened.private"
	KindPortOpenedLoopback ChangeKind = "port.opened.loopback"
	KindPortClosed         ChangeKind = "port.closed"
	KindPortProcessChanged ChangeKind = "port.process_changed"
)

// Services. There is deliberately no service.restarted: the facet
// carries {load, active, sub, enabled} and nothing else, the pid lives
// in Meta which the differ cannot see, and Meta is not persisted at
// all. A restart between two snapshots is genuinely invisible.
// Declaring a kind nothing can ever emit would be a lie in this table.
// Do not "fix" this by moving a pid into Attrs — that breaks dedup and
// is forbidden by .claude/rules/architecture.md.
const (
	KindServiceAdded             ChangeKind = "service.added"
	KindServiceRemoved           ChangeKind = "service.removed"
	KindServiceStarted           ChangeKind = "service.started"
	KindServiceStopped           ChangeKind = "service.stopped"
	KindServiceFailed            ChangeKind = "service.failed"
	KindServiceEnabled           ChangeKind = "service.enabled"
	KindServiceDisabled          ChangeKind = "service.disabled"
	KindServiceMasked            ChangeKind = "service.masked"
	KindServiceUnmasked          ChangeKind = "service.unmasked"
	KindServiceEnablementChanged ChangeKind = "service.enablement_changed"
	KindServiceUnitChanged       ChangeKind = "service.unit_changed"
)

// Packages. The reversibility assignment repays a second reading:
// reverting an upgrade is a downgrade, which CLAUDE.md refuses
// outright, while reverting a downgrade is an upgrade back to the
// recorded version, which is an ordinary package-manager operation.
const (
	KindPackageInstalled      ChangeKind = "package.installed"
	KindPackageRemoved        ChangeKind = "package.removed"
	KindPackageUpgraded       ChangeKind = "package.upgraded"
	KindPackageDowngraded     ChangeKind = "package.downgraded"
	KindPackageVersionChanged ChangeKind = "package.version_changed"
	KindPackageStatusChanged  ChangeKind = "package.status_changed"
)

// Configs.
const (
	KindConfigCreated             ChangeKind = "config.created"
	KindConfigModified            ChangeKind = "config.modified"
	KindConfigDeleted             ChangeKind = "config.deleted"
	KindConfigPermissionsChanged  ChangeKind = "config.permissions_changed"
	KindConfigTypeChanged         ChangeKind = "config.type_changed"
	KindConfigSymlinkTargetChange ChangeKind = "config.symlink_target_changed"
)

// Secrets. All REFUSED, structurally rather than by policy: we never
// stored the value, so we can never restore it.
const (
	KindSecretKeyAdded     ChangeKind = "secret.key_added"
	KindSecretKeyRemoved   ChangeKind = "secret.key_removed"
	KindSecretValueChanged ChangeKind = "secret.value_changed"
)

// Firewall. There is no firewall.disabled: `ufw status numbered` on a
// disabled firewall prints no numbered rules, so disabled and flushed
// are observationally identical with today's collector, and mining the
// raw fallback blob for the word "inactive" would be exactly the
// pretend-semantics the ADR forbids. firewall.flushed covers both.
//
// firewall.policy_changed is the one facet-wide event that is not
// about rules at all: a chain's default policy is what happens to a
// packet nothing matched, and flipping it is invisible in every rule
// item on the box.
const (
	KindFirewallRuleAdded      ChangeKind = "firewall.rule_added"
	KindFirewallRuleRemoved    ChangeKind = "firewall.rule_removed"
	KindFirewallRulesReordered ChangeKind = "firewall.rules_reordered"
	KindFirewallBackendChanged ChangeKind = "firewall.backend_changed"
	KindFirewallFlushed        ChangeKind = "firewall.flushed"
	KindFirewallRulesetChanged ChangeKind = "firewall.ruleset_changed"
	KindFirewallPolicyChanged  ChangeKind = "firewall.policy_changed"
)

// Cron.
const (
	KindCronAdded    ChangeKind = "cron.added"
	KindCronRemoved  ChangeKind = "cron.removed"
	KindCronModified ChangeKind = "cron.modified"
)

// Identity. Everything here is REFUSED except sudoers files and the
// addition of an SSH key. Two different reasons:
//
//   - /etc/passwd and /etc/group edits are refused by a CLAUDE.md
//     non-negotiable.
//   - An SSH key *removal* is refused structurally: the collector
//     hashes the key blob into a fingerprint and discards it, so the
//     key material to write back does not exist. A key *addition* is
//     merely risky, because the fingerprint is enough to find and
//     delete the line we know was added.
const (
	KindIdentityUserAdded           ChangeKind = "identity.user_added"
	KindIdentitySystemUserAdded     ChangeKind = "identity.system_user_added"
	KindIdentityUserRemoved         ChangeKind = "identity.user_removed"
	KindIdentityUIDChanged          ChangeKind = "identity.uid_changed"
	KindIdentityGIDChanged          ChangeKind = "identity.gid_changed"
	KindIdentityHomeChanged         ChangeKind = "identity.home_changed"
	KindIdentityShellChanged        ChangeKind = "identity.shell_changed"
	KindIdentityLoginEnabled        ChangeKind = "identity.login_enabled"
	KindIdentityLoginDisabled       ChangeKind = "identity.login_disabled"
	KindIdentityGroupAdded          ChangeKind = "identity.group_added"
	KindIdentityGroupRemoved        ChangeKind = "identity.group_removed"
	KindIdentityGroupMembersChanged ChangeKind = "identity.group_members_changed"
	KindIdentityGroupGIDChanged     ChangeKind = "identity.group_gid_changed"
	KindIdentitySudoerAdded         ChangeKind = "identity.sudoer_added"
	KindIdentitySudoerModified      ChangeKind = "identity.sudoer_modified"
	KindIdentitySudoerRemoved       ChangeKind = "identity.sudoer_removed"
	KindIdentitySSHKeyAdded         ChangeKind = "identity.ssh_key_added"
	KindIdentitySSHKeyRemoved       ChangeKind = "identity.ssh_key_removed"
)

// authPathGlobs are the config paths where any change is treated as
// security-critical. We cannot tell *which lines* changed — there is no
// text diffing in this pipeline and the content may have been redacted
// — so the escalation is on the file's identity and deliberately
// over-reports on this small, rarely-touched set.
//
// Only the /etc/ssh entries fire under the shipped defaults;
// collect.DefaultWatchPaths does not watch /etc/pam.d, /etc/sudoers or
// /etc/security, and sudoers reaches the differ through the identity
// facet instead. The rest are kept because configs.watch lets an
// operator add exactly those paths, and a severity table that only
// protected the default configuration would be a trap for the operator
// who hardens theirs.
var authPathGlobs = []string{
	ConfigFileItemPrefix + "/etc/ssh/*",
	ConfigFileItemPrefix + "/etc/pam.d/*",
	ConfigFileItemPrefix + "/etc/sudoers*",
	ConfigFileItemPrefix + "/etc/security/*",
	ConfigFileItemPrefix + "*authorized_keys*",
}

// privilegedGroups are the groups whose membership is effectively root
// access. docker and lxd are on the list on purpose: membership in
// either is trivially escalatable to root on the host.
var privilegedGroups = []string{"sudo", "wheel", "admin", "adm", "root", "docker", "lxd"}

// escalateAuthPaths returns one escalator per auth-sensitive config
// path, all raising to the given severity. Built rather than written
// out so the path list has exactly one definition.
func escalateAuthPaths(to Severity) []Escalator {
	escs := make([]Escalator, 0, len(authPathGlobs))
	for _, g := range authPathGlobs {
		escs = append(escs, Escalator{Condition: Condition{SubjectGlob: g}, To: to})
	}
	return escs
}

// escalatePrivilegedGroups returns one escalator per privileged group.
func escalatePrivilegedGroups(to Severity) []Escalator {
	escs := make([]Escalator, 0, len(privilegedGroups))
	for _, g := range privilegedGroups {
		escs = append(escs, Escalator{Condition: Condition{SubjectGlob: "identity:group:" + g}, To: to})
	}
	return escs
}

// redactedContentDemotions is the .claude/rules/secrets.md rule
// expressed as data: a stored config whose bytes were withheld or
// line-redacted cannot be written back faithfully. Redaction drops a
// value and, on a whole-line assignment, the rest of the line — an
// nginx directive loses its trailing semicolon and the file would fail
// its own syntax check. Refusing is the only honest answer.
var redactedContentDemotions = []Demotion{
	{Condition: Condition{Attr: AttrStorage, NotEquals: StorageContent}, To: ReversibilityRefused},
	{Condition: Condition{Attr: AttrRedactedLines, NotEquals: "0"}, To: ReversibilityRefused},
}

// ufwOnlyDemotion keeps a firewall rule change SAFE only for ufw, whose
// rules are declarative and re-addable by content. An nft or iptables
// rule is positional and its revert is a hand-built command, which is
// risky rather than safe. Written as a negative glob on purpose: a
// backend added later is treated as risky until someone decides
// otherwise, rather than inheriting ufw's safety by omission.
var ufwOnlyDemotion = []Demotion{
	{Condition: Condition{SubjectGlobNot: "fw:ufw:*"}, To: ReversibilityRisky},
}

// Kinds is the registry of every declared ChangeKind: the one place a
// severity and a reversibility are assigned. The completeness test
// enforces that every ChangeKind constant declared in this package has
// exactly one entry here, and vice versa.
var Kinds = map[ChangeKind]KindSpec{
	// Ports.
	KindPortOpenedPublic:   {Kind: KindPortOpenedPublic, BaseSeverity: SeverityCritical, Reversibility: ReversibilityRefused},
	KindPortOpenedPrivate:  {Kind: KindPortOpenedPrivate, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused},
	KindPortOpenedLoopback: {Kind: KindPortOpenedLoopback, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused},
	KindPortClosed:         {Kind: KindPortClosed, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindPortProcessChanged: {
		Kind: KindPortProcessChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "bind_class", Equals: "public"}, To: SeverityHigh}},
	},

	// Services.
	KindServiceAdded: {
		Kind: KindServiceAdded, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky,
		Escalators: []Escalator{{Condition: Condition{Attr: "enabled", Equals: "enabled"}, To: SeverityHigh}},
	},
	KindServiceRemoved: {Kind: KindServiceRemoved, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},
	KindServiceStarted: {Kind: KindServiceStarted, BaseSeverity: SeverityLow, Reversibility: ReversibilityRisky},
	KindServiceStopped: {
		Kind: KindServiceStopped, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky,
		Escalators: []Escalator{{Condition: Condition{Attr: "enabled", Equals: "enabled"}, To: SeverityHigh}},
	},
	KindServiceFailed:            {Kind: KindServiceFailed, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRisky},
	KindServiceEnabled:           {Kind: KindServiceEnabled, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky},
	KindServiceDisabled:          {Kind: KindServiceDisabled, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky},
	KindServiceMasked:            {Kind: KindServiceMasked, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRisky},
	KindServiceUnmasked:          {Kind: KindServiceUnmasked, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky},
	KindServiceEnablementChanged: {Kind: KindServiceEnablementChanged, BaseSeverity: SeverityLow, Reversibility: ReversibilityRisky},
	KindServiceUnitChanged:       {Kind: KindServiceUnitChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},

	// Packages.
	KindPackageInstalled:      {Kind: KindPackageInstalled, BaseSeverity: SeverityLow, Reversibility: ReversibilityRisky},
	KindPackageRemoved:        {Kind: KindPackageRemoved, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky},
	KindPackageUpgraded:       {Kind: KindPackageUpgraded, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused},
	KindPackageDowngraded:     {Kind: KindPackageDowngraded, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRisky},
	KindPackageVersionChanged: {Kind: KindPackageVersionChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindPackageStatusChanged:  {Kind: KindPackageStatusChanged, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused},

	// Configs.
	KindConfigCreated: {
		Kind: KindConfigCreated, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky,
		Escalators: escalateAuthPaths(SeverityCritical),
	},
	KindConfigModified: {
		Kind: KindConfigModified, BaseSeverity: SeverityMedium, Reversibility: ReversibilitySafe,
		Escalators: escalateAuthPaths(SeverityCritical),
		Demotions:  redactedContentDemotions,
	},
	KindConfigDeleted: {
		Kind: KindConfigDeleted, BaseSeverity: SeverityHigh, Reversibility: ReversibilitySafe,
		Escalators: escalateAuthPaths(SeverityCritical),
		Demotions:  redactedContentDemotions,
	},
	KindConfigPermissionsChanged: {
		Kind: KindConfigPermissionsChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilitySafe,
		Escalators: escalateAuthPaths(SeverityCritical),
	},
	KindConfigTypeChanged: {
		Kind: KindConfigTypeChanged, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "type", Equals: "symlink"}, To: SeverityCritical}},
	},
	KindConfigSymlinkTargetChange: {Kind: KindConfigSymlinkTargetChange, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},

	// Secrets.
	KindSecretKeyAdded:     {Kind: KindSecretKeyAdded, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},
	KindSecretKeyRemoved:   {Kind: KindSecretKeyRemoved, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindSecretValueChanged: {Kind: KindSecretValueChanged, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},

	// Firewall.
	KindFirewallRuleAdded: {
		Kind: KindFirewallRuleAdded, BaseSeverity: SeverityMedium, Reversibility: ReversibilitySafe,
		Demotions: ufwOnlyDemotion,
	},
	KindFirewallRuleRemoved: {
		Kind: KindFirewallRuleRemoved, BaseSeverity: SeverityHigh, Reversibility: ReversibilitySafe,
		Demotions: ufwOnlyDemotion,
	},
	KindFirewallRulesReordered: {Kind: KindFirewallRulesReordered, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky},
	KindFirewallBackendChanged: {Kind: KindFirewallBackendChanged, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},
	KindFirewallFlushed:        {Kind: KindFirewallFlushed, BaseSeverity: SeverityCritical, Reversibility: ReversibilityRefused},
	KindFirewallRulesetChanged: {Kind: KindFirewallRulesetChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	// A chain's default policy decides every packet no rule matched,
	// so moving it to accept opens the box wider than deleting any one
	// rule can — hence CRITICAL for that direction specifically. The
	// revert is a hand-built `iptables -P` or `nft ... policy`, which
	// is risky in the same sense a non-ufw rule revert is.
	KindFirewallPolicyChanged: {
		Kind: KindFirewallPolicyChanged, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRisky,
		Escalators: []Escalator{{Condition: Condition{Attr: "policy", Equals: "accept"}, To: SeverityCritical}},
	},

	// Cron. A job that runs as root is the escalation, and run-parts
	// entries under /etc/cron.{hourly,daily,...} run as root without
	// carrying a user attribute — hence the subject glob alongside it.
	KindCronAdded: {
		Kind: KindCronAdded, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky,
		Escalators: []Escalator{
			{Condition: Condition{Attr: "user", Equals: "root"}, To: SeverityHigh},
			{Condition: Condition{SubjectGlob: "cron:periodic:*"}, To: SeverityHigh},
		},
	},
	KindCronRemoved: {
		Kind: KindCronRemoved, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky,
		Escalators: []Escalator{
			{Condition: Condition{Attr: "user", Equals: "root"}, To: SeverityHigh},
			{Condition: Condition{SubjectGlob: "cron:periodic:*"}, To: SeverityHigh},
		},
	},
	KindCronModified: {
		Kind: KindCronModified, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRisky,
		Escalators: []Escalator{
			{Condition: Condition{Attr: "user", Equals: "root"}, To: SeverityHigh},
			{Condition: Condition{SubjectGlob: "cron:periodic:*"}, To: SeverityHigh},
		},
	},

	// Identity.
	KindIdentityUserAdded: {
		Kind: KindIdentityUserAdded, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "uid", Equals: "0"}, To: SeverityCritical}},
	},
	KindIdentitySystemUserAdded: {
		Kind: KindIdentitySystemUserAdded, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "uid", Equals: "0"}, To: SeverityCritical}},
	},
	KindIdentityUserRemoved: {Kind: KindIdentityUserRemoved, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},
	KindIdentityUIDChanged: {
		Kind: KindIdentityUIDChanged, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "uid", Equals: "0"}, To: SeverityCritical}},
	},
	KindIdentityGIDChanged: {
		Kind: KindIdentityGIDChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "gid", Equals: "0"}, To: SeverityHigh}},
	},
	KindIdentityHomeChanged:  {Kind: KindIdentityHomeChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindIdentityShellChanged: {Kind: KindIdentityShellChanged, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused},
	KindIdentityLoginEnabled: {
		Kind: KindIdentityLoginEnabled, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused,
		Escalators: []Escalator{{Condition: Condition{Attr: "uid", Equals: "0"}, To: SeverityCritical}},
	},
	KindIdentityLoginDisabled: {Kind: KindIdentityLoginDisabled, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindIdentityGroupAdded:    {Kind: KindIdentityGroupAdded, BaseSeverity: SeverityLow, Reversibility: ReversibilityRefused},
	KindIdentityGroupRemoved:  {Kind: KindIdentityGroupRemoved, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindIdentityGroupMembersChanged: {
		Kind: KindIdentityGroupMembersChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused,
		Escalators: escalatePrivilegedGroups(SeverityCritical),
	},
	KindIdentityGroupGIDChanged: {Kind: KindIdentityGroupGIDChanged, BaseSeverity: SeverityMedium, Reversibility: ReversibilityRefused},
	KindIdentitySudoerAdded: {
		Kind: KindIdentitySudoerAdded, BaseSeverity: SeverityCritical, Reversibility: ReversibilityRisky,
		Demotions: redactedContentDemotions,
	},
	KindIdentitySudoerModified: {
		Kind: KindIdentitySudoerModified, BaseSeverity: SeverityCritical, Reversibility: ReversibilityRisky,
		Demotions: redactedContentDemotions,
	},
	KindIdentitySudoerRemoved: {
		Kind: KindIdentitySudoerRemoved, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRisky,
		Demotions: redactedContentDemotions,
	},
	KindIdentitySSHKeyAdded:   {Kind: KindIdentitySSHKeyAdded, BaseSeverity: SeverityCritical, Reversibility: ReversibilityRisky},
	KindIdentitySSHKeyRemoved: {Kind: KindIdentitySSHKeyRemoved, BaseSeverity: SeverityHigh, Reversibility: ReversibilityRefused},
}

// Resolve returns the severity and reversibility for one change. It is
// the only entry point: no code outside this package computes either
// value, so a reviewer auditing "why is this CRITICAL" reads the Kinds
// table and nothing else.
//
// attrs are the change's effective attributes — After when the change
// has one, otherwise Before. Escalators only ever raise severity and
// demotions only ever move reversibility toward refused, so the order
// they are declared in cannot change the answer, only how quickly it
// is reached.
func Resolve(kind ChangeKind, subject ItemKey, attrs Attrs) (Severity, Reversibility, error) {
	spec, ok := Kinds[kind]
	if !ok {
		return 0, 0, fmt.Errorf("model: no Kinds entry for ChangeKind %q", kind)
	}

	sev := spec.BaseSeverity
	for _, e := range spec.Escalators {
		if e.matches(subject, attrs) && e.To > sev {
			sev = e.To
		}
	}

	rev := spec.Reversibility
	for _, d := range spec.Demotions {
		if d.matches(subject, attrs) && d.To > rev {
			rev = d.To
		}
	}
	return sev, rev, nil
}

// matches reports whether every set field of the condition holds.
func (c Condition) matches(subject ItemKey, attrs Attrs) bool {
	if c.SubjectGlob != "" && !matchGlob(c.SubjectGlob, string(subject)) {
		return false
	}
	if c.SubjectGlobNot != "" && matchGlob(c.SubjectGlobNot, string(subject)) {
		return false
	}
	if c.Attr != "" {
		v, present := attrs[c.Attr]
		if c.Equals != "" && v != c.Equals {
			return false
		}
		// NotEquals on an absent attribute does not hold: we have no
		// evidence either way, and inventing one would escalate or
		// refuse on the strength of a missing value.
		if c.NotEquals != "" && (!present || v == c.NotEquals) {
			return false
		}
	}
	return true
}

// matchGlob reports whether s matches pattern, where '*' matches any
// run of characters including '/' and ':'. Deliberately not
// path.Match: an ItemKey is not a filesystem path, and path.Match's
// rule that '*' never crosses a separator would make a pattern like
// "config:file:*authorized_keys" silently never match a real key.
func matchGlob(pattern, s string) bool {
	// Iterative two-pointer wildcard match: linear in len(s), no
	// recursion, no backtracking blowup on a pathological pattern.
	var (
		p, si       int
		star        = -1
		starMatched int
	)
	for si < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, starMatched, p = p, si, p+1
		case p < len(pattern) && pattern[p] == s[si]:
			p, si = p+1, si+1
		case star >= 0:
			starMatched++
			p, si = star+1, starMatched
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
