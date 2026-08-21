package diff

import (
	"sort"

	"github.com/rewind-project/rewind/internal/model"
)

// pairPositional matches items whose ItemKey encodes a position rather
// than an identity.
//
// Firewall rules and crontab lines are both keyed by index. Inserting
// one ufw rule at position 1 renumbers every rule below it, so a keyed
// set difference reports N removals and N additions for a change an
// operator would describe in four words. That output is the
// alarming-noise failure the ADR warns trains people to ignore the
// tool.
//
// So items in the affected families are matched on content instead:
// equal content keys pair up in ascending index order, which handles
// duplicates correctly, makes a pure renumbering produce nothing at
// all, and makes an insertion produce exactly one addition. Items
// outside the family fall through to normal keyed pairing, so a facet
// can mix positional and identity-keyed items — which both of these
// facets do.
//
// Pairing runs in two phases. Phase one matches on contentKey, which
// makes a renumbering invisible and an insertion a single addition.
// Phase two, which a caller enables with residualByKey, pairs whatever
// is left over by exact ItemKey, so a job edited *in place* reads as
// one modification rather than as a removal plus an addition.
//
// Phase two is exact-key rather than merely same-file for a reason
// that reaches past readability: a modification change carries one
// Subject, and Apply replays it by looking that subject up. Pairing two
// items with different keys would produce a change whose Before
// belongs to a key its Subject does not name, and replaying it would
// fail. Every modification this package emits has before.Key ==
// after.Key, and TestDiff_ModificationsNeverCrossItemKeys checks it.
//
// Only the cron classifier enables phase two. A firewall rule's text
// is its identity — an "edited" rule is a different rule — so the
// firewall classifier stops after phase one and reports a removal plus
// an addition, which is what actually happened.
//
// This is diff-internal normalization. Nothing stored changes, and the
// Subject of each resulting change is still the item's real ItemKey.
func pairPositional(
	before, after []model.Item,
	positional func(model.ItemKey) bool,
	contentKey func(model.Item) string,
	residualByKey bool,
) []pairing {
	var bPos, bKeyed, aPos, aKeyed []model.Item
	for _, it := range before {
		if positional(it.Key) {
			bPos = append(bPos, it)
		} else {
			bKeyed = append(bKeyed, it)
		}
	}
	for _, it := range after {
		if positional(it.Key) {
			aPos = append(aPos, it)
		} else {
			aKeyed = append(aKeyed, it)
		}
	}

	pairs := pairByKey(bKeyed, aKeyed)

	// Bucket both sides by content. Items arrive sorted by ItemKey,
	// which for these families is ascending index within a file or
	// chain, so appending preserves positional order within a bucket.
	buckets := map[string][]int{}
	for i, it := range bPos {
		k := contentKey(it)
		buckets[k] = append(buckets[k], i)
	}

	matchedBefore := make([]bool, len(bPos))
	matchedAfter := make([]bool, len(aPos))
	for i := range aPos {
		k := contentKey(aPos[i])
		if idxs := buckets[k]; len(idxs) > 0 {
			matchedBefore[idxs[0]] = true
			matchedAfter[i] = true
			buckets[k] = idxs[1:]
			pairs = append(pairs, pairing{before: &bPos[idxs[0]], after: &aPos[i]})
		}
	}

	if residualByKey {
		residual := make(map[model.ItemKey]int, len(bPos))
		for i := range bPos {
			if !matchedBefore[i] {
				residual[bPos[i].Key] = i
			}
		}
		for i := range aPos {
			if matchedAfter[i] {
				continue
			}
			if j, ok := residual[aPos[i].Key]; ok {
				matchedBefore[j] = true
				matchedAfter[i] = true
				delete(residual, aPos[i].Key)
				pairs = append(pairs, pairing{before: &bPos[j], after: &aPos[i]})
			}
		}
	}

	for i := range aPos {
		if !matchedAfter[i] {
			pairs = append(pairs, pairing{before: nil, after: &aPos[i]})
		}
	}
	for i := range bPos {
		if !matchedBefore[i] {
			pairs = append(pairs, pairing{before: &bPos[i], after: nil})
		}
	}

	// The pairing order above depends on input order; the engine's
	// final sort is by change identity, but sorting here too keeps
	// classification order deterministic for any classifier that
	// accumulates state.
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairSortKey(pairs[i]) < pairSortKey(pairs[j])
	})
	return pairs
}

func pairSortKey(p pairing) model.ItemKey {
	if p.after != nil {
		return p.after.Key
	}
	return p.before.Key
}
