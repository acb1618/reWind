package diff

import (
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// identityClassifier handles the four item families in the identity
// facet: users, groups, sudoers drop-in files, and SSH authorized keys.
type identityClassifier struct{}

func (identityClassifier) facet() model.FacetKind { return model.FacetIdentity }

// nologinShells are the conventional ways to say "this account cannot
// log in". The list is why "new user with a login shell" is expressed
// as two ChangeKinds rather than as an escalator: an Escalator matches
// one exact value, and there is no single value to match here.
// Choosing between kinds is classification, which is this package's
// job; the severity still comes from the table.
var nologinShells = map[string]bool{
	"/usr/sbin/nologin": true,
	"/sbin/nologin":     true,
	"/usr/bin/nologin":  true,
	"/bin/false":        true,
	"/usr/bin/false":    true,
	"/dev/null":         true,
}

// hasLoginShell reports whether an account can log in. An empty shell
// field is deliberately absent from the map above: passwd treats it as
// /bin/sh, so an empty shell is a login shell.
func hasLoginShell(shell string) bool { return !nologinShells[shell] }

func (c identityClassifier) classify(before, after *model.Item) (classification, bool) {
	key := string(keyOf(before, after))
	switch {
	case strings.HasPrefix(key, "identity:user:"):
		return c.classifyUser(before, after)
	case strings.HasPrefix(key, "identity:group:"):
		return c.classifyGroup(before, after)
	case strings.HasPrefix(key, "identity:sudoers:"):
		return c.classifySudoers(before, after)
	case strings.HasPrefix(key, "identity:sshkey:"):
		return c.classifySSHKey(before, after)
	default:
		return classification{}, false
	}
}

func (identityClassifier) classifyUser(before, after *model.Item) (classification, bool) {
	name := func(k model.ItemKey) string { return trimPrefix(string(k), "identity:user:") }

	switch {
	case before == nil:
		kind := model.KindIdentitySystemUserAdded
		if hasLoginShell(after.Attrs["shell"]) {
			kind = model.KindIdentityUserAdded
		}
		return classification{
			kind:    kind,
			subject: after.Key,
			display: displayf("%s", name(after.Key)),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindIdentityUserRemoved,
			subject: before.Key,
			display: displayf("%s", name(before.Key)),
			before:  before.Attrs,
		}, true
	}

	kind, ok := userTransitionKind(after.Key, before.Attrs, after.Attrs)
	if !ok {
		return classification{}, false
	}
	return classification{
		kind:    kind,
		subject: after.Key,
		display: displayf("%s", name(after.Key)),
		before:  before.Attrs,
		after:   after.Attrs,
	}, true
}

// userTransitionKind applies the precedence, most dangerous first. A
// uid change outranks everything: an account moving to uid 0 is the
// single most alarming thing /etc/passwd can express, and it would be
// invisible if a simultaneous shell change won instead.
func userTransitionKind(key model.ItemKey, before, after model.Attrs) (model.ChangeKind, bool) {
	if changed(key, before, after, "uid") {
		return model.KindIdentityUIDChanged, true
	}
	if changed(key, before, after, "gid") {
		return model.KindIdentityGIDChanged, true
	}
	if changed(key, before, after, "shell") {
		b, a := hasLoginShell(before["shell"]), hasLoginShell(after["shell"])
		switch {
		case !b && a:
			return model.KindIdentityLoginEnabled, true
		case b && !a:
			return model.KindIdentityLoginDisabled, true
		default:
			// bash to zsh. A preference, not a privilege change.
			return model.KindIdentityShellChanged, true
		}
	}
	if changed(key, before, after, "home") {
		return model.KindIdentityHomeChanged, true
	}
	return "", false
}

func (identityClassifier) classifyGroup(before, after *model.Item) (classification, bool) {
	name := func(k model.ItemKey) string { return trimPrefix(string(k), "identity:group:") }

	switch {
	case before == nil:
		return classification{
			kind:    model.KindIdentityGroupAdded,
			subject: after.Key,
			display: displayf("%s", name(after.Key)),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindIdentityGroupRemoved,
			subject: before.Key,
			display: displayf("%s", name(before.Key)),
			before:  before.Attrs,
		}, true

	case changed(after.Key, before.Attrs, after.Attrs, "members"):
		return classification{
			kind:    model.KindIdentityGroupMembersChanged,
			subject: after.Key,
			display: displayf("%s", name(after.Key)),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true

	case changed(after.Key, before.Attrs, after.Attrs, "gid"):
		return classification{
			kind:    model.KindIdentityGroupGIDChanged,
			subject: after.Key,
			display: displayf("%s", name(after.Key)),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true

	default:
		return classification{}, false
	}
}

// classifySudoers covers /etc/sudoers and every drop-in under
// /etc/sudoers.d. The item key carries the full path, so the display
// is the key with its prefix removed rather than a directory this
// package guesses at.
func (identityClassifier) classifySudoers(before, after *model.Item) (classification, bool) {
	name := func(k model.ItemKey) string { return trimPrefix(string(k), "identity:sudoers:") }

	switch {
	case before == nil:
		return classification{
			kind:    model.KindIdentitySudoerAdded,
			subject: after.Key,
			display: displayf("%s", name(after.Key)),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindIdentitySudoerRemoved,
			subject: before.Key,
			display: displayf("%s", name(before.Key)),
			before:  before.Attrs,
		}, true

	default:
		// sha256 hashes the file's original bytes, so it registers a
		// real edit whether or not the content was storable.
		if !changed(after.Key, before.Attrs, after.Attrs, "sha256") {
			return classification{}, false
		}
		return classification{
			kind:    model.KindIdentitySudoerModified,
			subject: after.Key,
			display: displayf("%s", name(after.Key)),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true
	}
}

// classifySSHKey has no modification branch, and cannot have one: the
// ItemKey embeds the key's fingerprint, so a rotated key is a
// different item. Every attribute is derived from the key.
func (identityClassifier) classifySSHKey(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		return classification{
			kind:    model.KindIdentitySSHKeyAdded,
			subject: after.Key,
			display: sshKeyDisplay(after.Attrs),
			after:   after.Attrs,
		}, true
	case after == nil:
		return classification{
			kind:    model.KindIdentitySSHKeyRemoved,
			subject: before.Key,
			display: sshKeyDisplay(before.Attrs),
			before:  before.Attrs,
		}, true
	default:
		return classification{}, false
	}
}

func sshKeyDisplay(a model.Attrs) string {
	return displayf("%s key %s for %s", a["keytype"], a["fingerprint"], a["user"])
}
