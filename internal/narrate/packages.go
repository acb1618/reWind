package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

// packageManagerHint names the command to reach for, based on the
// item's source attribute, so fix hints don't universally say "apt"
// on a box that installed something through snap or flatpak.
func packageManagerHint(source string) string {
	switch source {
	case "snap":
		return "snap"
	case "flatpak":
		return "flatpak"
	default:
		return "apt"
	}
}

var packageTemplates = map[model.ChangeKind]template{
	model.KindPackageInstalled: func(c model.Change) Narrative {
		mgr := packageManagerHint(afterAttr(c, "source"))
		return Narrative{
			Headline: fmt.Sprintf("A new package, %s, was installed.", c.Display),
			Detail:   fmt.Sprintf("%s: was not installed, is now at version %s.", c.Display, orUnknown(afterAttr(c, "version"))),
			Blast:    "It brought its own files, and possibly its own background services, onto this machine.",
			FixHint:  fmt.Sprintf("%s remove %s", mgr, packageNameOf(c.Subject)),
		}
	},

	model.KindPackageRemoved: func(c model.Change) Narrative {
		mgr := packageManagerHint(beforeAttr(c, "source"))
		return Narrative{
			Headline: fmt.Sprintf("The package %s was removed.", c.Display),
			Detail:   fmt.Sprintf("%s: was installed at version %s, is no longer present.", c.Display, orUnknown(beforeAttr(c, "version"))),
			Blast:    "Anything on this machine that depended on it will fail to run until it is reinstalled.",
			FixHint:  fmt.Sprintf("%s install %s", mgr, packageNameOf(c.Subject)),
		}
	},

	model.KindPackageUpgraded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The package %s was upgraded.", packageNameOf(c.Subject)),
			Detail:   fmt.Sprintf("%s: version moved from %s to %s.", packageNameOf(c.Subject), orUnknown(beforeAttr(c, "version")), orUnknown(afterAttr(c, "version"))),
			Blast:    "It is now running newer code, which can change behaviour even when the upgrade was routine.",
			FixHint:  "rewind refuses to downgrade a package automatically — pin and reinstall the earlier version by hand with your package manager if you need it back.",
		}
	},

	model.KindPackageDowngraded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The package %s was downgraded to an older version.", packageNameOf(c.Subject)),
			Detail:   fmt.Sprintf("%s: version moved from %s back to %s.", packageNameOf(c.Subject), orUnknown(beforeAttr(c, "version")), orUnknown(afterAttr(c, "version"))),
			Blast:    "It is now running older code, which may be missing fixes — including security fixes — that the newer version had.",
			FixHint:  fmt.Sprintf("%s install %s=%s", packageManagerHint(afterAttr(c, "source")), packageNameOf(c.Subject), orUnknown(beforeAttr(c, "version"))),
		}
	},

	model.KindPackageVersionChanged: func(c model.Change) Narrative {
		if beforeAttr(c, "version") == afterAttr(c, "version") && (beforeAttr(c, "origin") != afterAttr(c, "origin") || beforeAttr(c, "branch") != afterAttr(c, "branch")) {
			return Narrative{
				Headline: fmt.Sprintf("%s is now coming from a different source, at the same version.", packageNameOf(c.Subject)),
				Detail: fmt.Sprintf("%s: origin moved from %s to %s (branch %s → %s), version unchanged at %s.",
					packageNameOf(c.Subject), orUnknown(beforeAttr(c, "origin")), orUnknown(afterAttr(c, "origin")),
					orUnknown(beforeAttr(c, "branch")), orUnknown(afterAttr(c, "branch")), orUnknown(afterAttr(c, "version"))),
				Blast:   "Future updates to this package will come from the new source, which may sign, build, or vet its releases differently than the old one did.",
				FixHint: fmt.Sprintf("flatpak install --reinstall %s if the previous origin, %s, was the one you wanted.", packageNameOf(c.Subject), orUnknown(beforeAttr(c, "origin"))),
			}
		}
		return Narrative{
			Headline: fmt.Sprintf("The version of %s changed in a way rewind cannot tell is an upgrade or a downgrade.", packageNameOf(c.Subject)),
			Detail:   fmt.Sprintf("%s: version moved from %s to %s.", packageNameOf(c.Subject), orUnknown(beforeAttr(c, "version")), orUnknown(afterAttr(c, "version"))),
			Blast:    "It is running different code than before; whether that's newer or older isn't something rewind can determine from this source's version scheme.",
			FixHint:  fmt.Sprintf("%s install %s=%s", packageManagerHint(afterAttr(c, "source")), packageNameOf(c.Subject), orUnknown(beforeAttr(c, "version"))),
		}
	},

	model.KindPackageStatusChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The package %s changed status without changing version.", packageNameOf(c.Subject)),
			Detail:   fmt.Sprintf("%s: status moved from %q to %q.", packageNameOf(c.Subject), orUnknown(beforeAttr(c, "status")), orUnknown(afterAttr(c, "status"))),
			Blast:    "This can mean it was held back from upgrades, released from a hold, or flagged as needing reconfiguration.",
			FixHint:  fmt.Sprintf("%s-mark hold %s or unhold, depending on which way this needs to go back.", packageManagerHint(afterAttr(c, "source")), packageNameOf(c.Subject)),
		}
	},
}

// packageNameOf strips the "pkg:<source>:" prefix an ItemKey carries,
// leaving just the name a human would type at a package manager.
func packageNameOf(key model.ItemKey) string {
	s := string(key)
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return s[i+1:]
		}
	}
	return s
}
