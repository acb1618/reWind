package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

var secretTemplates = map[model.ChangeKind]template{
	model.KindSecretKeyAdded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A new credential named %q showed up in %s.", afterAttr(c, "key"), afterAttr(c, "path")),
			Detail:   fmt.Sprintf("%s: key %q is new. rewind never stores the value, only that this key now exists.", orUnknown(afterAttr(c, "path")), orUnknown(afterAttr(c, "key"))),
			Blast:    "Whatever this credential unlocks — a database, an API, another server — is now something this machine can authenticate as.",
			FixHint:  fmt.Sprintf("Open %s yourself and remove the line for %q; rewind never had the value to restore, only the key name.", afterAttr(c, "path"), afterAttr(c, "key")),
		}
	},

	model.KindSecretKeyRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A credential named %q disappeared from %s.", beforeAttr(c, "key"), beforeAttr(c, "path")),
			Detail:   fmt.Sprintf("%s: key %q is gone. rewind never stored the value, so there is nothing to restore, only the fact that it was there.", orUnknown(beforeAttr(c, "path")), orUnknown(beforeAttr(c, "key"))),
			Blast:    "Whatever authenticated using this credential will now fail until it is replaced.",
			FixHint:  fmt.Sprintf("Add %q back to %s with its real value — rewind never had the value and cannot supply it.", beforeAttr(c, "key"), beforeAttr(c, "path")),
		}
	},

	model.KindSecretValueChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The credential %q in %s was rotated.", afterAttr(c, "key"), afterAttr(c, "path")),
			Detail:   fmt.Sprintf("%s: key %q now hashes differently than before — the value changed, though rewind never stored either value.", orUnknown(afterAttr(c, "path")), orUnknown(afterAttr(c, "key"))),
			Blast:    "Anything still using the old value will start failing to authenticate; anything that reads this file fresh will pick up the new one.",
			FixHint:  fmt.Sprintf("If this rotation was unintended, set %q in %s back to its previous value from wherever it's actually kept — rewind never stored it.", afterAttr(c, "key"), afterAttr(c, "path")),
		}
	},
}
