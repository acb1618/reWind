package diff

import (
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// packagesClassifier turns package transitions into changes.
//
// The load-bearing detail is that `apt remove` does not delete the
// item. dpkg keeps a removed-but-not-purged package at
// "deinstall ok config-files", so removal is normally a *status*
// transition on a surviving item. Only `apt purge` deletes it. A
// classifier that only handled set difference would miss the single
// most common removal path entirely.
type packagesClassifier struct{}

func (packagesClassifier) facet() model.FacetKind { return model.FacetPackages }

func (packagesClassifier) classify(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		return classification{
			kind:    model.KindPackageInstalled,
			subject: after.Key,
			display: packageDisplay(after.Key, after.Attrs),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindPackageRemoved,
			subject: before.Key,
			display: packageDisplay(before.Key, before.Attrs),
			before:  before.Attrs,
		}, true
	}

	kind, ok := packageTransitionKind(after.Key, before.Attrs, after.Attrs)
	if !ok {
		return classification{}, false
	}
	return classification{
		kind:    kind,
		subject: after.Key,
		display: packageDisplay(after.Key, after.Attrs),
		before:  before.Attrs,
		after:   after.Attrs,
	}, true
}

func packageTransitionKind(key model.ItemKey, before, after model.Attrs) (model.ChangeKind, bool) {
	// Installed-ness first: it outranks a version move, and a package
	// that came back after being removed is an installation whatever
	// its version did.
	bInstalled, aInstalled := dpkgInstalled(before["status"]), dpkgInstalled(after["status"])
	if changed(key, before, after, "status") && bInstalled != aInstalled {
		if aInstalled {
			return model.KindPackageInstalled, true
		}
		return model.KindPackageRemoved, true
	}

	// A version or revision move. Which field carries the ordering
	// depends on the source: dpkg versions are orderable by Debian
	// policy, snap versions are arbitrary upstream strings whose
	// revision is the monotonic counter, and flatpak has neither.
	if changed(key, before, after, "version") || changed(key, before, after, "revision") {
		if c, ok := packageOrder(before, after); ok {
			switch {
			case c < 0:
				return model.KindPackageUpgraded, true
			case c > 0:
				return model.KindPackageDowngraded, true
			}
		}
		return model.KindPackageVersionChanged, true
	}

	if changed(key, before, after, "status") {
		// Same installed-ness, different status: a hold, an unhold,
		// or a reinstall-required flag.
		return model.KindPackageStatusChanged, true
	}

	// branch or origin moved on a flatpak: the app now comes from
	// somewhere else, which is a version-identity change we cannot
	// order.
	if anyChanged(key, before, after) {
		return model.KindPackageVersionChanged, true
	}
	return "", false
}

// packageOrder establishes the direction of a version move, preferring
// whichever field the source actually orders by.
func packageOrder(before, after model.Attrs) (int, bool) {
	if c, ok := compareVersions(after["source"], before["version"], after["version"]); ok {
		return c, true
	}
	return compareRevisions(before["revision"], after["revision"])
}

// dpkgInstalled reads the third field of a dpkg status triple
// ("install ok installed", "deinstall ok config-files"). Sources that
// carry no status — snap, flatpak — are installed by virtue of being
// listed at all.
func dpkgInstalled(status string) bool {
	if status == "" {
		return true
	}
	fields := strings.Fields(status)
	return len(fields) >= 3 && fields[2] == "installed"
}

// packageDisplay names the package, which lives in the key after
// "pkg:<source>:".
func packageDisplay(key model.ItemKey, attrs model.Attrs) string {
	name := string(key)
	if i := strings.LastIndex(name, ":"); i >= 0 {
		name = name[i+1:]
	}
	if v := attrs["version"]; v != "" {
		return displayf("%s %s", name, v)
	}
	return displayf("%s", name)
}
