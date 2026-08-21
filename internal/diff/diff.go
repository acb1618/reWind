package diff

import (
	"errors"
	"fmt"
	"sort"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// ErrNotComparable reports two snapshots that cannot meaningfully be
// diffed at all — a different machine, or a different schema version.
// This is distinct from "nothing changed" and from a facet rewind
// could not observe; both of those are ordinary results.
var ErrNotComparable = errors.New("diff: snapshots are not comparable")

// FacetObservation records how completely one facet was observed
// across the window. It exists because ADR-0001 Decision 5 requires the
// differ to say when a facet was incompletely observed rather than
// silently reporting less: "no changes" and "we could not see" must
// never look the same to an operator.
type FacetObservation struct {
	Kind         model.FacetKind
	BeforeStatus model.FacetStatus
	AfterStatus  model.FacetStatus
	// Comparable is false when either side was unavailable or absent,
	// in which case no changes at all were emitted for this facet.
	Comparable bool
	// DeletionsSuppressed is true when a degraded facet on either side
	// meant items that disappeared were not reported as deletions.
	// Things may have gone away and rewind deliberately did not say so.
	DeletionsSuppressed bool
	// SuppressedDeletions counts them.
	SuppressedDeletions int
	// Note is a redaction-safe explanation for a human.
	Note string
}

// Report is the full result of a diff.
type Report struct {
	From    model.SnapshotID
	To      model.SnapshotID
	Changes []model.Change
	// Facets is one observation per facet present on either side,
	// sorted by kind.
	Facets []FacetObservation
	// UnknownAttrs names attributes that appeared in the data with no
	// entry in the significance table, sorted and deduplicated. A
	// collector that grows an attribute shows up here rather than
	// being silently compared or silently dropped.
	UnknownAttrs []string
	// Notes are snapshot-level observations, e.g. that the machine
	// rebooted during the window.
	Notes []string
}

// facetOrder is the fixed order facets are processed and reported in.
// Lexicographic on the kind string, so it needs no maintenance when a
// facet is added.
func facetOrder(a, b model.FacetKind) bool { return a < b }

// Diff returns the typed changes between two snapshots.
//
// It is the signature the build plan specifies and a thin wrapper over
// DiffReport; callers that need to know whether a facet was fully
// observed — narration and revert both do — use DiffReport instead.
func Diff(before, after model.Snapshot) ([]model.Change, error) {
	report, err := DiffReport(before, after)
	if err != nil {
		return nil, err
	}
	return report.Changes, nil
}

// DiffReport returns the changes between two snapshots along with how
// completely each facet was observed.
//
// The result is a pure function of its inputs: item order and map
// iteration order cannot affect it, and the same pair of snapshots
// always produces the same bytes.
func DiffReport(before, after model.Snapshot) (Report, error) {
	if err := comparable(before, after); err != nil {
		return Report{}, err
	}

	report := Report{From: before.ID, To: after.ID}
	if before.Host.BootID != after.Host.BootID && before.Host.BootID != "" && after.Host.BootID != "" {
		// Not an error, and worth leading with: after a reboot,
		// service and port churn is expected rather than suspicious.
		report.Notes = append(report.Notes, "the machine rebooted during this window")
	}

	kinds := facetKinds(before, after)
	unknown := map[string]struct{}{}

	for _, kind := range kinds {
		bf, bok := before.Facets[kind]
		af, aok := after.Facets[kind]

		obs := FacetObservation{Kind: kind, BeforeStatus: statusOf(bf, bok), AfterStatus: statusOf(af, aok)}
		if !comparableFacet(obs) {
			obs.Note = incomparableNote(obs)
			report.Facets = append(report.Facets, obs)
			continue
		}
		obs.Comparable = true

		cls, suppressed, unknownHere := diffFacet(bf, af)
		obs.SuppressedDeletions = suppressed
		obs.DeletionsSuppressed = suppressed > 0
		if bf.Status != model.FacetOK || af.Status != model.FacetOK {
			obs.Note = "this facet was incompletely observed, so anything that disappeared was not reported as a deletion"
		}
		for _, a := range unknownHere {
			unknown[a] = struct{}{}
		}

		for _, c := range cls {
			change, err := toChange(kind, bf, af, before, after, c)
			if err != nil {
				return Report{}, err
			}
			report.Changes = append(report.Changes, change)
		}
		report.Facets = append(report.Facets, obs)
	}

	for a := range unknown {
		report.UnknownAttrs = append(report.UnknownAttrs, a)
	}
	sort.Strings(report.UnknownAttrs)

	if err := finalize(&report); err != nil {
		return Report{}, err
	}
	return report, nil
}

// comparable rejects the snapshot pairs where a diff would be garbage
// rather than merely empty.
func comparable(before, after model.Snapshot) error {
	if before.SchemaVer != after.SchemaVer {
		return fmt.Errorf("%w: schema versions %d and %d differ, so the attribute vocabularies are not the same",
			ErrNotComparable, before.SchemaVer, after.SchemaVer)
	}
	if before.Host.MachineID != "" && after.Host.MachineID != "" && before.Host.MachineID != after.Host.MachineID {
		return fmt.Errorf("%w: the snapshots are from different machines", ErrNotComparable)
	}
	if !before.TakenAt.IsZero() && !after.TakenAt.IsZero() && after.TakenAt.Before(before.TakenAt) {
		return fmt.Errorf("%w: the 'after' snapshot was taken before the 'before' snapshot", ErrNotComparable)
	}
	return nil
}

// facetKinds returns every facet present on either side, in order.
func facetKinds(before, after model.Snapshot) []model.FacetKind {
	seen := map[model.FacetKind]struct{}{}
	for k := range before.Facets {
		seen[k] = struct{}{}
	}
	for k := range after.Facets {
		seen[k] = struct{}{}
	}
	kinds := make([]model.FacetKind, 0, len(seen))
	for k := range seen {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return facetOrder(kinds[i], kinds[j]) })
	return kinds
}

// statusOf reports a facet's status, treating an absent facet as
// unavailable: we have no observation either way, which is exactly
// what unavailable means.
func statusOf(f model.Facet, present bool) model.FacetStatus {
	if !present {
		return model.FacetUnavailable
	}
	return f.Status
}

// comparableFacet decides whether a facet pair yields changes at all.
//
// Degraded on either side still yields additions and modifications —
// per ADR Decision 5, a thing we observed is evidence regardless of
// what we missed — and only deletions are held back.
//
// Unavailable is different, and the distinction is the whole point:
// unavailable means Available() returned false and Collect was never
// called. Installing `ss` on a box that lacked it would otherwise
// fabricate a screen of port.opened changes, several of them CRITICAL,
// describing sockets that had been listening for a year. That is the
// 260-phantom-deletions failure pointed the other way.
func comparableFacet(obs FacetObservation) bool {
	return obs.BeforeStatus != model.FacetUnavailable && obs.AfterStatus != model.FacetUnavailable
}

func incomparableNote(obs FacetObservation) string {
	switch {
	case obs.BeforeStatus == model.FacetUnavailable && obs.AfterStatus == model.FacetUnavailable:
		// Normal: no rpm on a Debian box. Nothing to say.
		return ""
	case obs.BeforeStatus == model.FacetUnavailable:
		return "this facet could not be collected at the start of the window, so nothing here is reported as new"
	default:
		return "this facet could not be collected at the end of the window, so nothing here is reported as changed"
	}
}

// diffFacet pairs the two facets' items, classifies each transition,
// and returns the classifications along with the number of deletions
// it suppressed and any attribute names with no significance rule.
func diffFacet(before, after model.Facet) (cls []classification, suppressed int, unknown []string) {
	c, ok := classifiers[after.Kind]
	if !ok {
		c, ok = classifiers[before.Kind]
	}
	if !ok {
		return nil, 0, nil
	}

	// Work on sorted copies. Collectors and the store both hand over
	// items already sorted by key, but nothing in this package's
	// contract should depend on that: the positional pairing and the
	// firewall's chain-order comparison both read items in sequence,
	// and a caller passing an unsorted facet must not get a different
	// answer. The order-independence property test asserts exactly
	// this, and caught it.
	beforeItems := sortedItems(before.Items)
	afterItems := sortedItems(after.Items)

	var pairs []pairing
	if p, isPairer := c.(pairer); isPairer {
		pairs = p.pair(beforeItems, afterItems)
	} else {
		pairs = pairByKey(beforeItems, afterItems)
	}

	// Deletions require Status == ok on BOTH sides. This is the single
	// most likely source of alarming wrong output in the product: a
	// services collector that times out and returns 40 units instead
	// of 300 would otherwise report 260 services removed.
	allowDeletions := before.Status == model.FacetOK && after.Status == model.FacetOK

	for _, p := range pairs {
		if p.after == nil && !allowDeletions {
			suppressed++
			continue
		}
		if p.before != nil && p.after != nil {
			_, u := changedAttrs(p.after.Key, p.before.Attrs, p.after.Attrs)
			unknown = append(unknown, u...)
		}
		if cl, ok := c.classify(p.before, p.after); ok {
			cls = append(cls, cl)
		}
	}

	if cp, isCollapser := c.(collapser); isCollapser {
		sortedBefore, sortedAfter := before, after
		sortedBefore.Items, sortedAfter.Items = beforeItems, afterItems
		cls = cp.collapse(sortedBefore, sortedAfter, cls)
	}
	return cls, suppressed, unknown
}

// sortedItems returns a copy of items ordered by key.
func sortedItems(items []model.Item) []model.Item {
	out := append([]model.Item(nil), items...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// pairByKey is the default pairing: keyed set difference on ItemKey.
func pairByKey(before, after []model.Item) []pairing {
	byKey := make(map[model.ItemKey]*model.Item, len(before))
	for i := range before {
		byKey[before[i].Key] = &before[i]
	}

	pairs := make([]pairing, 0, len(before)+len(after))
	matched := make(map[model.ItemKey]struct{}, len(after))
	for i := range after {
		a := &after[i]
		matched[a.Key] = struct{}{}
		pairs = append(pairs, pairing{before: byKey[a.Key], after: a})
	}
	for i := range before {
		b := &before[i]
		if _, ok := matched[b.Key]; !ok {
			pairs = append(pairs, pairing{before: b, after: nil})
		}
	}
	return pairs
}

// toChange turns a classification into a full model.Change, resolving
// severity and reversibility through model.Resolve — the only place
// either is decided.
func toChange(kind model.FacetKind, bf, af model.Facet, before, after model.Snapshot, c classification) (model.Change, error) {
	effective := c.after
	if effective == nil {
		effective = c.before
	}
	sev, rev, err := model.Resolve(c.kind, c.subject, effective)
	if err != nil {
		return model.Change{}, fmt.Errorf("diff: classifying %s: %w", c.subject, err)
	}
	return model.Change{
		Kind:          c.kind,
		Facet:         kind,
		Subject:       c.subject,
		Display:       c.display,
		Before:        c.before,
		After:         c.after,
		Severity:      sev,
		Reversibility: rev,
		Evidence: model.Evidence{
			FromSnapshot: before.ID,
			ToSnapshot:   after.ID,
			FromDigest:   bf.Digest,
			ToDigest:     af.Digest,
		},
	}, nil
}

// finalize sorts the changes into their stable order and assigns ids.
//
// Severity is deliberately NOT in the sort key. Change.ID is a
// user-facing handle — `rewind revert --change 3` — and if severity
// led the order, tuning a single escalator would silently renumber
// every change in every report, so a diff printed yesterday would
// point at something else today. Step 8 sorts a copy by severity for
// display; ids stay derived from identity alone.
func finalize(report *Report) error {
	sort.Slice(report.Changes, func(i, j int) bool {
		a, b := report.Changes[i], report.Changes[j]
		if a.Facet != b.Facet {
			return facetOrder(a.Facet, b.Facet)
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Kind < b.Kind
	})

	// The sort key is only total if no two changes share
	// (facet, subject, kind). One change per item makes that true by
	// construction — but "by construction" is exactly the kind of
	// claim that quietly stops holding, so check it on every run
	// rather than asserting it in a comment.
	type identity struct {
		facet   model.FacetKind
		subject model.ItemKey
		kind    model.ChangeKind
	}
	seen := make(map[identity]struct{}, len(report.Changes))
	for i := range report.Changes {
		id := identity{report.Changes[i].Facet, report.Changes[i].Subject, report.Changes[i].Kind}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("diff: internal error: two changes share facet %s, subject %s and kind %s, so the ordering is not total",
				id.facet, redact.SanitizeText(string(id.subject)), id.kind)
		}
		seen[id] = struct{}{}
		report.Changes[i].ID = i + 1
	}
	return nil
}
