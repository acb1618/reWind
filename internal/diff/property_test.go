package diff

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// propertyCases is the corpus size. The build plan's exit gate is
// >= 10,000 generated cases; -short trims it so `go test -short` stays
// quick without weakening the gate that CI runs.
const propertyCases = 10000

func caseCount(t *testing.T) int {
	if testing.Short() {
		return 200
	}
	return propertyCases
}

// TestProperty_DiffOfIdenticalSnapshotsIsEmpty is the headline
// property: rewind must never invent a change. A tool that reports
// churn on an untouched box is worse than no tool, because the
// operator learns to skim past the one line that mattered.
func TestProperty_DiffOfIdenticalSnapshotsIsEmpty(t *testing.T) {
	for seed := 0; seed < caseCount(t); seed++ {
		g := newGen(uint64(seed))
		s := g.genSnapshot(t, genFacetKinds, true)

		changes, err := Diff(s, s)
		if err != nil {
			t.Fatalf("seed %d: Diff: %v", seed, err)
		}
		if len(changes) != 0 {
			t.Fatalf("seed %d: diffing a snapshot against itself produced %v", seed, kindsOf(changes))
		}
	}
}

// TestProperty_DiffIsOrderIndependent pins the determinism requirement.
// Item order and Go's randomized map iteration must not reach the
// output: the same two snapshots always produce the same bytes.
func TestProperty_DiffIsOrderIndependent(t *testing.T) {
	for seed := 0; seed < caseCount(t)/10; seed++ {
		g := newGen(uint64(seed))
		before := g.genSnapshot(t, genFacetKinds, true)
		after := g.mutate(t, before, genFacetKinds)

		want, err := DiffReport(before, after)
		if err != nil {
			t.Fatalf("seed %d: DiffReport: %v", seed, err)
		}
		wantJSON := mustJSON(t, want)

		// Several runs, because a single one could match by luck: map
		// iteration order varies per range statement, not per process.
		r := rand.New(rand.NewPCG(uint64(seed), 99))
		for attempt := 0; attempt < 5; attempt++ {
			got, err := DiffReport(shuffleItems(t, before, r), shuffleItems(t, after, r))
			if err != nil {
				t.Fatalf("seed %d: DiffReport on shuffled input: %v", seed, err)
			}
			if gotJSON := mustJSON(t, got); gotJSON != wantJSON {
				t.Fatalf("seed %d attempt %d: shuffling the input changed the output\ngot  %s\nwant %s",
					seed, attempt, gotJSON, wantJSON)
			}
		}
	}
}

// TestProperty_ApplyReplaysTheDiff is the strong form of the build
// plan's replay requirement: for every generated pair, replaying the
// whole change set onto `before` reproduces `after` exactly. It proves
// the differ is lossless — every difference it saw is carried in a
// change, and nothing it emitted is fabricated.
func TestProperty_ApplyReplaysTheDiff(t *testing.T) {
	for seed := 0; seed < caseCount(t); seed++ {
		g := newGen(uint64(seed))
		before := g.genSnapshot(t, replayableFacetKinds, false)
		after := g.mutate(t, before, replayableFacetKinds)

		report, err := DiffReport(before, after)
		if err != nil {
			t.Fatalf("seed %d: DiffReport: %v", seed, err)
		}

		for _, kind := range replayableFacetKinds {
			got, err := Apply(before.Facets[kind], changesFor(report.Changes, kind), DirectionForward)
			if err != nil {
				t.Fatalf("seed %d, facet %s: Apply: %v", seed, kind, err)
			}
			if !SameItems(got, after.Facets[kind]) {
				t.Fatalf("seed %d, facet %s: replaying the diff did not reproduce the later facet\ngot  %v\nwant %v",
					seed, kind, got.Items, after.Facets[kind].Items)
			}
			if got.Digest != after.Facets[kind].Digest {
				t.Fatalf("seed %d, facet %s: digest %s, want %s", seed, kind, got.Digest, after.Facets[kind].Digest)
			}
		}
	}
}

// TestProperty_SafeChangesReplayExactly is the requirement as the
// build plan words it, and the one that makes Step 9 trustworthy: for
// a corpus whose every change is classified SAFE, filtering to the
// SAFE changes and applying them still reproduces `after` exactly.
//
// The corpus is restricted to the configs facet with stored,
// unredacted content — which is exactly the set the reversibility
// table calls SAFE, and exactly what a revert engine will be asked to
// rewrite.
func TestProperty_SafeChangesReplayExactly(t *testing.T) {
	for seed := 0; seed < caseCount(t); seed++ {
		g := newGen(uint64(seed))
		before := g.genSafeConfigsSnapshot(t)
		after := g.mutateSafeConfigs(t, before)

		report, err := DiffReport(before, after)
		if err != nil {
			t.Fatalf("seed %d: DiffReport: %v", seed, err)
		}

		var safe []model.Change
		for _, c := range report.Changes {
			if c.Reversibility != model.ReversibilitySafe {
				t.Fatalf("seed %d: the safe corpus produced a %v change (%s on %s)",
					seed, c.Reversibility, c.Kind, c.Subject)
			}
			safe = append(safe, c)
		}

		got, err := Apply(before.Facets[model.FacetConfigs], safe, DirectionForward)
		if err != nil {
			t.Fatalf("seed %d: Apply: %v", seed, err)
		}
		if !SameItems(got, after.Facets[model.FacetConfigs]) {
			t.Fatalf("seed %d: applying the safe change set did not reproduce the later facet\ngot  %v\nwant %v",
				seed, got.Items, after.Facets[model.FacetConfigs].Items)
		}
	}
}

// TestProperty_ApplyRoundTrips: undoing a diff returns the earlier
// state. This is the operation a revert actually performs.
func TestProperty_ApplyRoundTrips(t *testing.T) {
	for seed := 0; seed < caseCount(t)/5; seed++ {
		g := newGen(uint64(seed))
		before := g.genSnapshot(t, replayableFacetKinds, false)
		after := g.mutate(t, before, replayableFacetKinds)

		report, err := DiffReport(before, after)
		if err != nil {
			t.Fatalf("seed %d: DiffReport: %v", seed, err)
		}

		for _, kind := range replayableFacetKinds {
			changes := changesFor(report.Changes, kind)
			forward, err := Apply(before.Facets[kind], changes, DirectionForward)
			if err != nil {
				t.Fatalf("seed %d, facet %s: Apply forward: %v", seed, kind, err)
			}
			back, err := Apply(forward, changes, DirectionReverse)
			if err != nil {
				t.Fatalf("seed %d, facet %s: Apply reverse: %v", seed, kind, err)
			}
			if back.Digest != before.Facets[kind].Digest {
				t.Fatalf("seed %d, facet %s: round trip digest %s, want %s",
					seed, kind, back.Digest, before.Facets[kind].Digest)
			}
		}
	}
}

// TestDiff_ModificationsNeverCrossItemKeys is the invariant the
// positional pairing has to preserve for Apply to work at all: a
// change that modifies an item names the same key on both sides. If a
// pairing ever matched two differently-keyed items and reported a
// modification, replaying it would look up a subject that is not there.
func TestDiff_ModificationsNeverCrossItemKeys(t *testing.T) {
	for seed := 0; seed < caseCount(t)/10; seed++ {
		g := newGen(uint64(seed))
		before := g.genSnapshot(t, genFacetKinds, false)
		after := g.mutate(t, before, genFacetKinds)

		report, err := DiffReport(before, after)
		if err != nil {
			t.Fatalf("seed %d: DiffReport: %v", seed, err)
		}
		for _, c := range report.Changes {
			if c.Before == nil || c.After == nil {
				continue
			}
			// A modification's subject must exist on both sides.
			if !hasItem(before.Facets[c.Facet], c.Subject) || !hasItem(after.Facets[c.Facet], c.Subject) {
				// firewall.flushed is a facet-level aggregate with a
				// synthetic before/after, and is exempt by design.
				if c.Kind == model.KindFirewallFlushed {
					continue
				}
				t.Fatalf("seed %d: change %s on %s reports a modification of an item that is not on both sides",
					seed, c.Kind, c.Subject)
			}
		}
	}
}

// TestDiff_EveryChangeValidates keeps the differ's output inside the
// domain model's own rules.
func TestDiff_EveryChangeValidates(t *testing.T) {
	for seed := 0; seed < caseCount(t)/10; seed++ {
		g := newGen(uint64(seed))
		before := g.genSnapshot(t, genFacetKinds, true)
		after := g.mutate(t, before, genFacetKinds)

		report, err := DiffReport(before, after)
		if err != nil {
			t.Fatalf("seed %d: DiffReport: %v", seed, err)
		}
		for i, c := range report.Changes {
			if err := model.ValidateChange(c); err != nil {
				t.Fatalf("seed %d: change %d is invalid: %v", seed, i, err)
			}
			if c.ID != i+1 {
				t.Fatalf("seed %d: change ids are not 1-based and contiguous: got %d at index %d", seed, c.ID, i)
			}
		}
		if len(report.UnknownAttrs) != 0 {
			t.Fatalf("seed %d: attributes with no significance rule reached the differ: %v", seed, report.UnknownAttrs)
		}
	}
}

// genSafeConfigsSnapshot builds a configs facet whose every file has
// stored, unredacted content — the only shape the reversibility table
// calls SAFE.
func (g *gen) genSafeConfigsSnapshot(t *testing.T) model.Snapshot {
	t.Helper()

	n := 1 + g.intn(8)
	items := make([]model.Item, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, g.safeConfigItem(i))
	}
	return snap(t, facet(t, model.FacetConfigs, items...))
}

func (g *gen) safeConfigItem(i int) model.Item {
	h := g.genHash()
	return item(fmt.Sprintf("config:file:/etc/safe%d.conf", i),
		"type", "file",
		"mode", g.pick("0644", "0600", "0755"),
		"uid", g.pick("0", "33"),
		"gid", g.pick("0", "33"),
		"size", fmt.Sprintf("%d", 10+g.intn(9000)),
		model.AttrSHA256, h,
		model.AttrStorage, model.StorageContent,
		model.AttrStoredSHA256, h,
		model.AttrRedactedLines, "0")
}

// mutateSafeConfigs only edits and chmods.
//
// Deliberately no creations or deletions: config.created is RISKY —
// undoing a creation means deleting a file, which is not a rewrite —
// so including one would put a non-SAFE change in a corpus whose whole
// point is that every change in it is SAFE. This keeps the assertion
// on the SAFE rewrite path, which is the one Step 9 implements first.
func (g *gen) mutateSafeConfigs(t *testing.T, s model.Snapshot) model.Snapshot {
	t.Helper()

	f := s.Facets[model.FacetConfigs]
	out := make([]model.Item, 0, len(f.Items)+2)
	for _, before := range f.Items {
		next := before
		switch {
		case g.chance(30):
			// An edit.
			h := g.genHash()
			next = item(string(before.Key))
			for k, v := range before.Attrs {
				next.Attrs[k] = v
			}
			next.Attrs[model.AttrSHA256] = h
			next.Attrs[model.AttrStoredSHA256] = h
			next.Attrs["size"] = fmt.Sprintf("%d", 10+g.intn(9000))
		case g.chance(20):
			// A chmod.
			next = item(string(before.Key))
			for k, v := range before.Attrs {
				next.Attrs[k] = v
			}
			next.Attrs["mode"] = g.pick("0600", "0640", "0644", "0755")
		}
		out = append(out, next)
	}

	next := snap(t, facet(t, model.FacetConfigs, out...))
	next.TakenAt = s.TakenAt.Add(time.Minute)
	return next
}

func changesFor(changes []model.Change, kind model.FacetKind) []model.Change {
	var out []model.Change
	for _, c := range changes {
		if c.Facet == kind {
			out = append(out, c)
		}
	}
	return out
}

func hasItem(f model.Facet, key model.ItemKey) bool {
	for _, it := range f.Items {
		if it.Key == key {
			return true
		}
	}
	return false
}

// shuffleItems returns the snapshot with every facet's items in a
// random order. The facets themselves live in a map, whose iteration
// order Go already randomizes per range statement.
func shuffleItems(t *testing.T, s model.Snapshot, r *rand.Rand) model.Snapshot {
	t.Helper()

	facets := make(map[model.FacetKind]model.Facet, len(s.Facets))
	for kind, f := range s.Facets {
		items := append([]model.Item(nil), f.Items...)
		r.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
		shuffled := f
		shuffled.Items = items
		facets[kind] = shuffled
	}
	out := s
	out.Facets = facets
	return out
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}
