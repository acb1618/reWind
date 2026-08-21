package collect

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// DefaultTimeout bounds how long a single collector may run before Run
// abandons it and reports a degraded facet in its place.
const DefaultTimeout = 5 * time.Second

// Collector produces one facet of system state.
type Collector interface {
	// Kind identifies which facet this collector produces.
	Kind() model.FacetKind
	// Collect gathers the facet's items. It should return promptly
	// when ctx is canceled; Run cancels ctx on timeout regardless of
	// whether Collect honors it.
	Collect(ctx context.Context) (model.Facet, error)
	// Available reports whether this collector applies on the running
	// system. When false, Run does not call Collect and reports the
	// facet as unavailable instead.
	Available() bool
}

// job tracks one in-flight collector run.
type job struct {
	kind    model.FacetKind
	started time.Time
	done    chan model.Facet
	ctx     context.Context
	cancel  context.CancelFunc
}

// Run executes every collector in parallel, each bounded by timeout
// (DefaultTimeout is used when timeout <= 0), and returns one facet
// per collector kind. Run never fails: an unavailable, erroring,
// panicking, or hanging collector yields an unavailable or degraded
// facet in its place rather than aborting the snapshot. A collector
// that ignores ctx cancellation does not block Run past timeout — Run
// simply stops waiting on it and reports a timeout facet, leaving the
// abandoned goroutine to exit on its own.
//
// Several collectors may legitimately claim the same kind — the dpkg
// and RPM packages collectors both produce model.FacetPackages, and
// exactly one of them is Available on any given box. Run resolves a
// kind by availability: the single available collector produces the
// facet, and the kind is reported unavailable only when none of its
// collectors is available. Two available collectors for one kind is a
// wiring bug with no correct answer — picking one would make the
// snapshot depend on slice order — so the facet degrades rather than
// silently reporting half a box's packages.
func Run(ctx context.Context, collectors []Collector, timeout time.Duration) map[model.FacetKind]model.Facet {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	kinds, byKind := groupByKind(collectors)

	results := make(map[model.FacetKind]model.Facet, len(kinds))
	jobs := make([]job, 0, len(kinds))

	for _, kind := range kinds {
		started := time.Now().UTC()

		var available []Collector
		for _, c := range byKind[kind] {
			if c.Available() {
				available = append(available, c)
			}
		}

		switch {
		case len(available) == 0:
			results[kind] = model.Facet{Kind: kind, Status: model.FacetUnavailable, CollectedAt: started}
		case len(available) > 1:
			results[kind] = degradedFacet(kind, started,
				fmt.Errorf("%d collectors claim facet %s; refusing to pick one", len(available), kind))
		default:
			cctx, cancel := context.WithTimeout(ctx, timeout)
			j := job{kind: kind, started: started, done: make(chan model.Facet, 1), ctx: cctx, cancel: cancel}
			jobs = append(jobs, j)
			go runOne(available[0], j)
		}
	}

	for _, j := range jobs {
		select {
		case f := <-j.done:
			results[j.kind] = f
		case <-j.ctx.Done():
			results[j.kind] = degradedFacet(j.kind, j.started, fmt.Errorf("timed out after %s", timeout))
		}
		j.cancel()
	}

	return results
}

// groupByKind buckets collectors by the kind they claim, returning the
// kinds in first-appearance order so Run's scheduling stays
// deterministic for a given collector slice.
func groupByKind(collectors []Collector) ([]model.FacetKind, map[model.FacetKind][]Collector) {
	kinds := make([]model.FacetKind, 0, len(collectors))
	byKind := make(map[model.FacetKind][]Collector, len(collectors))
	for _, c := range collectors {
		kind := c.Kind()
		if _, seen := byKind[kind]; !seen {
			kinds = append(kinds, kind)
		}
		byKind[kind] = append(byKind[kind], c)
	}
	return kinds, byKind
}

// runOne runs one collector and delivers its result on j.done, turning
// a panic into a degraded facet rather than crashing the daemon.
func runOne(c Collector, j job) {
	defer func() {
		if r := recover(); r != nil {
			j.done <- degradedFacet(j.kind, j.started, fmt.Errorf("collector panicked: %v", r))
		}
	}()
	f, err := c.Collect(j.ctx)
	if err != nil {
		j.done <- degradedFacet(j.kind, j.started, err)
		return
	}
	j.done <- f
}

// degradedFacet builds a facet with no items reporting the given
// failure, with a redaction-safe error message.
func degradedFacet(kind model.FacetKind, started time.Time, err error) model.Facet {
	return model.Facet{
		Kind:        kind,
		Status:      model.FacetDegraded,
		CollectedAt: started,
		Duration:    time.Since(started),
		Err:         err.Error(),
	}
}

// buildFacet sorts items by Key, sets Status/Err from errs (degraded
// if non-empty, ok otherwise), and computes Digest whenever there is
// something to hash: always when the facet is ok, and whenever a
// degraded facet still managed to gather some items. The result is
// validated before it is returned; an invalid facet degrades to an
// item-less one rather than travelling on to fail store.Put.
func buildFacet(kind model.FacetKind, items []model.Item, errs []string, startedAt time.Time) model.Facet {
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })

	f := model.Facet{
		Kind:        kind,
		Items:       items,
		CollectedAt: startedAt,
		Duration:    time.Since(startedAt),
	}
	if len(errs) > 0 {
		f.Status = model.FacetDegraded
		f.Err = strings.Join(errs, "; ")
	} else {
		f.Status = model.FacetOK
	}

	if f.Status == model.FacetOK || len(items) > 0 {
		if digest, err := model.DigestFacetItems(items); err == nil {
			f.Digest = digest
		}
	}

	// Validate our own output before handing it to a caller that will
	// eventually hand it to store.Put. ValidateSnapshot rejects a
	// facet whose items are not strictly sorted, so a collector that
	// emits a duplicate ItemKey would otherwise fail the whole Put
	// and lose every other facet's data with it. Degrading this one
	// facet is the compliant failure: a broken collector never aborts
	// a snapshot.
	if err := model.ValidateFacet(f); err != nil {
		return degradedFacet(kind, startedAt, fmt.Errorf("collector produced an invalid facet: %w", err))
	}

	return f
}
