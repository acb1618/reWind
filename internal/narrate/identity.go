package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

var identityTemplates = map[model.ChangeKind]template{
	model.KindIdentityUserAdded: func(c model.Change) Narrative {
		root := afterAttr(c, "uid") == "0"
		headline := fmt.Sprintf("A new user account, %s, was created and can log in.", c.Display)
		blast := "Whoever has its password or SSH key can now log into this machine as this user."
		if root {
			headline = fmt.Sprintf("A new user account, %s, was created with root's UID and can log in.", c.Display)
			blast = "Whoever has its password or SSH key can log into this machine with full root privileges."
		}
		return Narrative{
			Headline: headline,
			Detail:   fmt.Sprintf("%s: did not exist before, now present with uid %s, shell %s, home %s.", c.Display, orUnknown(afterAttr(c, "uid")), orUnknown(afterAttr(c, "shell")), orUnknown(afterAttr(c, "home"))),
			Blast:    blast,
			FixHint:  fmt.Sprintf("userdel -r %s", c.Display),
		}
	},

	model.KindIdentitySystemUserAdded: func(c model.Change) Narrative {
		root := afterAttr(c, "uid") == "0"
		headline := fmt.Sprintf("A new system account, %s, was created; it has no login shell.", c.Display)
		if root {
			headline = fmt.Sprintf("A new account, %s, was created with root's UID, though it has no login shell.", c.Display)
		}
		return Narrative{
			Headline: headline,
			Detail:   fmt.Sprintf("%s: did not exist before, now present with uid %s, shell %s.", c.Display, orUnknown(afterAttr(c, "uid")), orUnknown(afterAttr(c, "shell"))),
			Blast:    "System accounts like this are usually created by a package to run a service under its own identity — it typically cannot be used to log in directly.",
			FixHint:  fmt.Sprintf("userdel -r %s", c.Display),
		}
	},

	model.KindIdentityUserRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The user account %s was deleted.", c.Display),
			Detail:   fmt.Sprintf("%s: existed with uid %s, home %s, no longer exists.", c.Display, orUnknown(beforeAttr(c, "uid")), orUnknown(beforeAttr(c, "home"))),
			Blast:    "Anything still running as this user, owned by this uid, or scheduled to log in as them will start failing.",
			FixHint:  "rewind refuses to recreate a deleted account automatically — recreate it by hand with useradd, matching the original uid if it matters.",
		}
	},

	model.KindIdentityUIDChanged: func(c model.Change) Narrative {
		toRoot := afterAttr(c, "uid") == "0"
		blast := "Every file this user owns and every permission check that uses their uid now resolves differently."
		if toRoot {
			blast = "This account now has uid 0 — full root — regardless of what its username suggests."
		}
		return Narrative{
			Headline: fmt.Sprintf("The user %s was given a different numeric ID.", c.Display),
			Detail:   fmt.Sprintf("%s: uid changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "uid")), orUnknown(afterAttr(c, "uid"))),
			Blast:    blast,
			FixHint:  fmt.Sprintf("usermod -u %s %s", orUnknown(beforeAttr(c, "uid")), c.Display),
		}
	},

	model.KindIdentityGIDChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The user %s was moved to a different primary group.", c.Display),
			Detail:   fmt.Sprintf("%s: gid changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "gid")), orUnknown(afterAttr(c, "gid"))),
			Blast:    "Files this user creates from now on will be group-owned differently, and group-based permission checks may pass or fail where they didn't before.",
			FixHint:  fmt.Sprintf("usermod -g %s %s", orUnknown(beforeAttr(c, "gid")), c.Display),
		}
	},

	model.KindIdentityHomeChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The user %s now has a different home directory.", c.Display),
			Detail:   fmt.Sprintf("%s: home changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "home")), orUnknown(afterAttr(c, "home"))),
			Blast:    "SSH keys, shell config, and anything else this user keeps in their home directory will now be read from the new location instead.",
			FixHint:  fmt.Sprintf("usermod -d %s %s", orUnknown(beforeAttr(c, "home")), c.Display),
		}
	},

	model.KindIdentityShellChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The user %s now logs in with a different shell.", c.Display),
			Detail:   fmt.Sprintf("%s: shell changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "shell")), orUnknown(afterAttr(c, "shell"))),
			Blast:    "This changes what runs when this user opens an interactive session; it does not by itself change whether they can log in.",
			FixHint:  fmt.Sprintf("usermod -s %s %s", orUnknown(beforeAttr(c, "shell")), c.Display),
		}
	},

	model.KindIdentityLoginEnabled: func(c model.Change) Narrative {
		root := afterAttr(c, "uid") == "0"
		blast := "Whoever has this account's password or an SSH key for it can now open an interactive session on this machine."
		if root {
			blast = "Whoever has this account's password or an SSH key for it can now log in with full root privileges."
		}
		return Narrative{
			Headline: fmt.Sprintf("The account %s can log in now — it couldn't before.", c.Display),
			Detail:   fmt.Sprintf("%s: shell changed from %s to %s, which can now be used to log in.", c.Display, orUnknown(beforeAttr(c, "shell")), orUnknown(afterAttr(c, "shell"))),
			Blast:    blast,
			FixHint:  fmt.Sprintf("usermod -s %s %s", orUnknown(beforeAttr(c, "shell")), c.Display),
		}
	},

	model.KindIdentityLoginDisabled: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The account %s can no longer log in.", c.Display),
			Detail:   fmt.Sprintf("%s: shell changed from %s to %s, which cannot be used to log in.", c.Display, orUnknown(beforeAttr(c, "shell")), orUnknown(afterAttr(c, "shell"))),
			Blast:    "Anyone who used to log in as this account — a person or an automated process — will be locked out until this is reversed.",
			FixHint:  fmt.Sprintf("usermod -s %s %s", orUnknown(beforeAttr(c, "shell")), c.Display),
		}
	},

	model.KindIdentityGroupAdded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A new group, %s, was created.", c.Display),
			Detail:   fmt.Sprintf("%s: did not exist before, now present with gid %s and members: %s.", c.Display, orUnknown(afterAttr(c, "gid")), orNone(afterAttr(c, "members"))),
			Blast:    "Its members, if any, now share whatever access this group grants — which depends entirely on which files and permissions name it.",
			FixHint:  fmt.Sprintf("groupdel %s", c.Display),
		}
	},

	model.KindIdentityGroupRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The group %s was deleted.", c.Display),
			Detail:   fmt.Sprintf("%s: existed with gid %s and members: %s, no longer exists.", c.Display, orUnknown(beforeAttr(c, "gid")), orNone(beforeAttr(c, "members"))),
			Blast:    "Any file or permission that referred to this group by name will now fail to resolve it.",
			FixHint:  fmt.Sprintf("groupadd -g %s %s", orUnknown(beforeAttr(c, "gid")), c.Display),
		}
	},

	model.KindIdentityGroupMembersChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("Who belongs to the group %s changed.", c.Display),
			Detail:   fmt.Sprintf("%s: members changed from [%s] to [%s].", c.Display, orNone(beforeAttr(c, "members")), orNone(afterAttr(c, "members"))),
			Blast:    "Everyone now in this group has whatever access it grants; anyone removed from it has just lost that access.",
			FixHint:  fmt.Sprintf("gpasswd -M %s %s", orNone(beforeAttr(c, "members")), c.Display),
		}
	},

	model.KindIdentityGroupGIDChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The group %s was given a different numeric ID.", c.Display),
			Detail:   fmt.Sprintf("%s: gid changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "gid")), orUnknown(afterAttr(c, "gid"))),
			Blast:    "Files group-owned by the old gid no longer belong to this group's name; permission checks that rely on group membership may now behave differently.",
			FixHint:  fmt.Sprintf("groupmod -g %s %s", orUnknown(beforeAttr(c, "gid")), c.Display),
		}
	},

	model.KindIdentitySudoerAdded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A new sudo rules file appeared: %s.", c.Display),
			Detail:   fmt.Sprintf("%s: did not exist before, now present.", c.Display),
			Blast:    "Whatever this file grants, someone can now run as root — or as whatever user it names — without needing that user's own password.",
			FixHint:  fmt.Sprintf("rm %s", c.Display),
		}
	},

	model.KindIdentitySudoerModified: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The sudo rules in %s were edited.", c.Display),
			Detail:   fmt.Sprintf("%s: content changed.", c.Display),
			Blast:    "Who can run what as root through sudo, on this machine, may be different now than it was a moment ago.",
			FixHint:  fmt.Sprintf("visudo -c -f %s after restoring its previous content, so a bad edit can never be left active.", c.Display),
		}
	},

	model.KindIdentitySudoerRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A sudo rules file was deleted: %s.", c.Display),
			Detail:   fmt.Sprintf("%s: existed before, is now gone.", c.Display),
			Blast:    "Whatever sudo access this file used to grant no longer works — anyone relying on it will be denied at their next sudo attempt.",
			FixHint:  fmt.Sprintf("Recreate %s with its previous rules and validate it with visudo -c -f %s before trusting it.", c.Display, c.Display),
		}
	},

	model.KindIdentitySSHKeyAdded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A new SSH key was authorized to log in as %s.", afterAttr(c, "user")),
			Detail:   fmt.Sprintf("%s authorized_keys: a new %s key was added, fingerprint %s.", orUnknown(afterAttr(c, "user")), orUnknown(afterAttr(c, "keytype")), orUnknown(afterAttr(c, "fingerprint"))),
			Blast:    fmt.Sprintf("Whoever holds the private half of this key can now log in as %s without a password.", orUnknown(afterAttr(c, "user"))),
			FixHint:  fmt.Sprintf("Remove the line with fingerprint %s from %s's ~/.ssh/authorized_keys.", orUnknown(afterAttr(c, "fingerprint")), orUnknown(afterAttr(c, "user"))),
		}
	},

	model.KindIdentitySSHKeyRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("An SSH key can no longer log in as %s.", beforeAttr(c, "user")),
			Detail:   fmt.Sprintf("%s authorized_keys: a %s key was removed, fingerprint %s.", orUnknown(beforeAttr(c, "user")), orUnknown(beforeAttr(c, "keytype")), orUnknown(beforeAttr(c, "fingerprint"))),
			Blast:    "Whoever used to log in with this key is now locked out until a working key is added back.",
			FixHint:  "rewind only ever stored this key's fingerprint, never its bytes — the person who holds the matching private key needs to re-add their own public key by hand.",
		}
	},
}
