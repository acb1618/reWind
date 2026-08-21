package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

// wasStored reports whether a config item's content is something
// rewind actually kept, as opposed to metadata-only. Templates use it
// to decide whether "before → after" can talk about content at all.
func wasStored(attrs model.Attrs) bool {
	return attrs != nil && attrs[model.AttrStorage] == model.StorageContent
}

var configTemplates = map[model.ChangeKind]template{
	model.KindConfigCreated: func(c model.Change) Narrative {
		stored := wasStored(c.After)
		detail := fmt.Sprintf("%s: did not exist before, now present (%s bytes, mode %s).", c.Display, orUnknown(afterAttr(c, "size")), orUnknown(afterAttr(c, "mode")))
		if !stored {
			detail += " Its content was not stored — " + reasonPhrase(afterAttr(c, "reason")) + "."
		}
		return Narrative{
			Headline: fmt.Sprintf("A new config file appeared: %s.", c.Display),
			Detail:   detail,
			Blast:    "Whatever reads this file — a service, a cron job, a startup script — will now see settings that didn't exist a moment ago.",
			FixHint:  fmt.Sprintf("rm %s (only if you're sure nothing else created it on purpose since this snapshot).", c.Display),
		}
	},

	model.KindConfigModified: func(c model.Change) Narrative {
		stored := wasStored(c.Before) && wasStored(c.After)
		detail := fmt.Sprintf("%s: content changed (size %s → %s).", c.Display, orUnknown(beforeAttr(c, "size")), orUnknown(afterAttr(c, "size")))
		if !stored {
			detail = fmt.Sprintf("%s: content changed, but rewind cannot show you the difference — %s.", c.Display, reasonPhrase(afterAttr(c, "reason")))
		}
		return Narrative{
			Headline: fmt.Sprintf("%s was edited.", c.Display),
			Detail:   detail,
			Blast:    "Whatever reads this file will behave according to the new settings the next time it starts or reloads.",
			FixHint:  "rewind revert --change <id> will restore the previous file content and validate it before touching anything, if the content was stored.",
		}
	},

	model.KindConfigDeleted: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("%s was deleted.", c.Display),
			Detail:   fmt.Sprintf("%s: existed at %s bytes, mode %s, is now gone.", c.Display, orUnknown(beforeAttr(c, "size")), orUnknown(beforeAttr(c, "mode"))),
			Blast:    "Whatever reads this file will now fall back to a built-in default, fail to start, or silently lose the setting it held — which one depends on the program.",
			FixHint:  "rewind revert --change <id> will recreate it from the stored content, if the content was stored.",
		}
	},

	model.KindConfigPermissionsChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("Who can read or write %s changed.", c.Display),
			Detail: fmt.Sprintf("%s: mode %s → %s, owner %s:%s → %s:%s.",
				c.Display, orUnknown(beforeAttr(c, "mode")), orUnknown(afterAttr(c, "mode")),
				orUnknown(beforeAttr(c, "uid")), orUnknown(beforeAttr(c, "gid")), orUnknown(afterAttr(c, "uid")), orUnknown(afterAttr(c, "gid"))),
			Blast:   "This can widen or narrow who on this machine is able to read secrets in the file or tamper with the settings it holds.",
			FixHint: fmt.Sprintf("chmod %s %s && chown %s:%s %s", orUnknown(beforeAttr(c, "mode")), c.Display, orUnknown(beforeAttr(c, "uid")), orUnknown(beforeAttr(c, "gid")), c.Display),
		}
	},

	model.KindConfigTypeChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("%s is no longer the kind of file it was.", c.Display),
			Detail:   fmt.Sprintf("%s: was a %s, is now a %s.", c.Display, orUnknown(beforeAttr(c, "type")), orUnknown(afterAttr(c, "type"))),
			Blast:    "If this path is now a symlink, whatever reads it may actually be reading a completely different file somewhere else on disk.",
			FixHint:  fmt.Sprintf("rm %s and restore the original %s from backup or from the package that provided it.", c.Display, orUnknown(beforeAttr(c, "type"))),
		}
	},

	model.KindConfigSymlinkTargetChange: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("%s now points somewhere else.", c.Display),
			Detail:   fmt.Sprintf("%s: symlink target changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "target")), orUnknown(afterAttr(c, "target"))),
			Blast:    "Anything that opens this path is now reading a different file than before, wherever the new target leads.",
			FixHint:  fmt.Sprintf("ln -sfn %s %s", orUnknown(beforeAttr(c, "target")), c.Display),
		}
	},
}

// reasonPhrase turns a redact.Reason string into a clause that fits
// after "because" without the reader needing to know what a
// "disposition" is.
func reasonPhrase(reason string) string {
	switch reason {
	case "secret_name", "pem_private_key", "entropy_density", "tiny_credential", "residual":
		return "it looked like it might contain a credential"
	case "oversize":
		return "the file was too large to store"
	case "unreadable":
		return "rewind could not read it"
	case "not_regular":
		return "it isn't a plain file"
	case "binary":
		return "it isn't text"
	case "budget":
		return "rewind ran out of room to store more config content in this snapshot"
	default:
		return "rewind chose not to store its content"
	}
}
