package diff

import (
	"errors"
	"fmt"
	"sort"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// Errors Apply returns when a change cannot be replayed onto a facet.
var (
	// ErrFacetMismatch is a change aimed at a different facet than the
	// one being applied. A caller bug, not a data condition, so it is
	// an error rather than a silent skip.
	ErrFacetMismatch = errors.New("diff: change belongs to a different facet")
	// ErrItemMissing is a change that modifies or deletes an item the
	// facet does not have.
	ErrItemMissing = errors.New("diff: change targets an item that is not present")
	// ErrItemExists is a creation whose subject is already present.
	ErrItemExists = errors.New("diff: change creates an item that already exists")
	// ErrDrift is a change whose Before does not match the item as it
	// currently stands. This is the check that makes a revert safe:
	// the world moved after the change was computed, and applying it
	// anyway would overwrite whatever moved it.
	ErrDrift = errors.New("diff: the item has drifted since the change was computed")
)

// Direction selects whether a change set is replayed forward
// (before to after) or in reverse (after back to before).
type Direction uint8

const (
	// DirectionForward replays changes as they were observed.
	DirectionForward Direction = iota
	// DirectionReverse undoes them, which is what a revert computes.
	DirectionReverse
)

// Apply replays changes onto a facet and returns the result.
//
// It is pure: no I/O, no host access, and — deliberately — no
// knowledge of any ChangeKind. Apply reads only Subject, Before and
// After, which makes it total over the whole taxonomy and means adding
// a sixtieth kind cannot break it or the properties tested against it.
//
// Only Items and Digest are meaningful in the result. Status, Err,
// CollectedAt and Duration are carried through untouched, and Contents
// is always nil: the differ never sees file bytes, so Apply has none
// to place, and a revert reads them back from the store by path.
//
// This function is the definition of what a revert should produce. The
// property tests assert that replaying a diff reproduces the later
// snapshot exactly, which is what makes that definition checkable
// rather than merely stated.
//
// It models facets whose ItemKey is an identity. The firewall and cron
// facets key their items by *position* — "fw:ufw:3",
// "cron:system:/etc/crontab:0" — so their key set is not preserved
// across a change: inserting a rule shifts every key below it, and an
// added job can land on a key another job used to hold. Their changes
// are correct and revertible, but the revert rewrites the crontab or
// issues `ufw delete` rather than replaying items by key, so do not
// reach for Apply there.
func Apply(f model.Facet, changes []model.Change, dir Direction) (model.Facet, error) {
	items := make(map[model.ItemKey]model.Attrs, len(f.Items))
	for _, it := range f.Items {
		items[it.Key] = cloneAttrs(it.Attrs)
	}

	for _, c := range changes {
		if c.Facet != f.Kind {
			return model.Facet{}, fmt.Errorf("%w: change %d is for %s, facet is %s",
				ErrFacetMismatch, c.ID, c.Facet, f.Kind)
		}
		from, to := c.Before, c.After
		if dir == DirectionReverse {
			from, to = c.After, c.Before
		}
		if err := applyOne(items, c.Subject, from, to); err != nil {
			return model.Facet{}, fmt.Errorf("change %d (%s on %s): %w",
				c.ID, c.Kind, redact.SanitizeText(string(c.Subject)), err)
		}
	}

	out := f
	out.Contents = nil
	out.Items = make([]model.Item, 0, len(items))
	for key, attrs := range items {
		out.Items = append(out.Items, model.Item{Key: key, Attrs: attrs})
	}
	sort.Slice(out.Items, func(i, j int) bool { return out.Items[i].Key < out.Items[j].Key })

	digest, err := model.DigestFacetItems(out.Items)
	if err != nil {
		return model.Facet{}, fmt.Errorf("diff: digesting applied facet: %w", err)
	}
	out.Digest = digest

	if err := model.ValidateFacet(out); err != nil {
		return model.Facet{}, fmt.Errorf("diff: applied facet is invalid: %w", err)
	}
	return out, nil
}

// applyOne replays a single transition. from nil is a creation, to nil
// is a deletion, and both non-nil replaces the item's attributes —
// which is exact because a change carries the item's full attributes
// on both sides, and because the differ emits at most one change per
// item.
func applyOne(items map[model.ItemKey]model.Attrs, subject model.ItemKey, from, to model.Attrs) error {
	live, present := items[subject]

	switch {
	case from == nil && to == nil:
		return fmt.Errorf("diff: change has neither a before nor an after state")

	case from == nil:
		if present {
			return ErrItemExists
		}
		items[subject] = cloneAttrs(to)
		return nil

	case to == nil:
		if !present {
			return ErrItemMissing
		}
		if !sameAttrs(live, from) {
			return ErrDrift
		}
		delete(items, subject)
		return nil

	default:
		if !present {
			return ErrItemMissing
		}
		if !sameAttrs(live, from) {
			return ErrDrift
		}
		items[subject] = cloneAttrs(to)
		return nil
	}
}

// SameItems reports whether two facets hold the same items with the
// same attributes, ignoring status, timing and stored content.
func SameItems(a, b model.Facet) bool {
	if len(a.Items) != len(b.Items) {
		return false
	}
	byKey := make(map[model.ItemKey]model.Attrs, len(a.Items))
	for _, it := range a.Items {
		byKey[it.Key] = it.Attrs
	}
	for _, it := range b.Items {
		other, ok := byKey[it.Key]
		if !ok || !sameAttrs(other, it.Attrs) {
			return false
		}
	}
	return true
}

func sameAttrs(a, b model.Attrs) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if other, ok := b[k]; !ok || other != v {
			return false
		}
	}
	return true
}

func cloneAttrs(a model.Attrs) model.Attrs {
	out := make(model.Attrs, len(a))
	for k, v := range a {
		out[k] = v
	}
	return out
}
