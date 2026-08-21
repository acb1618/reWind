package diff

import (
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// configsClassifier handles both item families the configs collector
// emits: watched files, and the secret key names found inside them.
//
// Secret items are the only way "this credential's value changed" can
// ever be reported for a file whose content was withheld — the marker
// hash for a redacted file lives in a git blob no change record can
// reach. That is why they are items rather than an attribute.
type configsClassifier struct{}

func (configsClassifier) facet() model.FacetKind { return model.FacetConfigs }

func (c configsClassifier) classify(before, after *model.Item) (classification, bool) {
	key := keyOf(before, after)
	if strings.HasPrefix(string(key), model.ConfigSecretItemPrefix) {
		return c.classifySecret(before, after)
	}
	return c.classifyFile(before, after)
}

func (configsClassifier) classifyFile(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		return classification{
			kind:    model.KindConfigCreated,
			subject: after.Key,
			display: configDisplay(after.Key),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindConfigDeleted,
			subject: before.Key,
			display: configDisplay(before.Key),
			before:  before.Attrs,
		}, true
	}

	kind, ok := configTransitionKind(after.Key, before.Attrs, after.Attrs)
	if !ok {
		return classification{}, false
	}
	return classification{
		kind:    kind,
		subject: after.Key,
		display: configDisplay(after.Key),
		before:  before.Attrs,
		after:   after.Attrs,
	}, true
}

// configTransitionKind applies the precedence: what the file *is*,
// then where it points, then what it contains, then who may read it.
func configTransitionKind(key model.ItemKey, before, after model.Attrs) (model.ChangeKind, bool) {
	// A regular file that became a symlink, FIFO or device node. This
	// has to come first and has to exist: sha256 goes from a real hash
	// to "" across such a swap, which the unknown-value rule correctly
	// suppresses, so without this branch the allowlist-escape threat
	// the collector explicitly watches for would report nothing at all.
	if changed(key, before, after, "type") {
		return model.KindConfigTypeChanged, true
	}
	if changed(key, before, after, "target") {
		return model.KindConfigSymlinkTargetChange, true
	}
	// Content. sha256 is unknownable, so an unreadable or oversize
	// file falls back to size — the only evidence left for a file
	// whose bytes rewind is not allowed to hash.
	if changed(key, before, after, model.AttrSHA256) || changed(key, before, after, "size") {
		return model.KindConfigModified, true
	}
	if changed(key, before, after, "mode") ||
		changed(key, before, after, "uid") ||
		changed(key, before, after, "gid") {
		return model.KindConfigPermissionsChanged, true
	}
	return "", false
}

func (configsClassifier) classifySecret(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		return classification{
			kind:    model.KindSecretKeyAdded,
			subject: after.Key,
			display: secretDisplay(after.Attrs),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindSecretKeyRemoved,
			subject: before.Key,
			display: secretDisplay(before.Attrs),
			before:  before.Attrs,
		}, true

	default:
		if !changed(after.Key, before.Attrs, after.Attrs, "value_sha256") {
			return classification{}, false
		}
		return classification{
			kind:    model.KindSecretValueChanged,
			subject: after.Key,
			display: secretDisplay(after.Attrs),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true
	}
}

func configDisplay(key model.ItemKey) string {
	return displayf("%s", trimPrefix(string(key), model.ConfigFileItemPrefix))
}

// secretDisplay names the key and the file it lives in. It reads the
// path and key attributes rather than splitting the ItemKey, because a
// watched path may itself contain a colon and the split would be
// ambiguous. It never renders a value; there is no value to render.
func secretDisplay(a model.Attrs) string {
	return displayf("%s in %s", a["key"], a["path"])
}

// keyOf returns whichever side of a pairing exists.
func keyOf(before, after *model.Item) model.ItemKey {
	if after != nil {
		return after.Key
	}
	return before.Key
}
