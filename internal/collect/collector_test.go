package collect

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// fakeCollector is a Collector double for exercising Run's scheduling
// behavior without shelling out.
type fakeCollector struct {
	kind      model.FacetKind
	available bool
	collect   func(ctx context.Context) (model.Facet, error)
}

func (f *fakeCollector) Kind() model.FacetKind { return f.kind }
func (f *fakeCollector) Available() bool       { return f.available }
func (f *fakeCollector) Collect(ctx context.Context) (model.Facet, error) {
	return f.collect(ctx)
}

func okFacet(kind model.FacetKind) model.Facet {
	return model.Facet{
		Kind:        kind,
		Status:      model.FacetOK,
		Digest:      strings.Repeat("a", 64),
		CollectedAt: time.Now().UTC(),
	}
}

func TestRun_UnavailableSkipsCollect(t *testing.T) {
	calledCollect := false
	c := &fakeCollector{
		kind:      model.FacetCron,
		available: false,
		collect: func(ctx context.Context) (model.Facet, error) {
			calledCollect = true
			return model.Facet{}, nil
		},
	}

	results := Run(context.Background(), []Collector{c}, 50*time.Millisecond)

	if calledCollect {
		t.Fatalf("Collect must not be called when Available() is false")
	}
	f, ok := results[model.FacetCron]
	if !ok || f.Status != model.FacetUnavailable {
		t.Fatalf("got %+v, want an unavailable facet", f)
	}
}

func TestRun_CollectorError(t *testing.T) {
	c := &fakeCollector{
		kind:      model.FacetCron,
		available: true,
		collect: func(ctx context.Context) (model.Facet, error) {
			return model.Facet{}, errors.New("boom")
		},
	}

	results := Run(context.Background(), []Collector{c}, 50*time.Millisecond)

	f := results[model.FacetCron]
	if f.Status != model.FacetDegraded || !strings.Contains(f.Err, "boom") {
		t.Fatalf("got %+v, want a degraded facet mentioning %q", f, "boom")
	}
}

func TestRun_CollectorPanicDegradesRatherThanCrashing(t *testing.T) {
	c := &fakeCollector{
		kind:      model.FacetCron,
		available: true,
		collect: func(ctx context.Context) (model.Facet, error) {
			panic("kaboom")
		},
	}

	results := Run(context.Background(), []Collector{c}, 50*time.Millisecond)

	f := results[model.FacetCron]
	if f.Status != model.FacetDegraded || !strings.Contains(f.Err, "kaboom") {
		t.Fatalf("got %+v, want a degraded facet mentioning the panic", f)
	}
}

func TestRun_HangingCollectorDoesNotBlock(t *testing.T) {
	c := &fakeCollector{
		kind:      model.FacetCron,
		available: true,
		collect: func(ctx context.Context) (model.Facet, error) {
			// Deliberately ignores ctx cancellation, unlike a
			// well-behaved exec-based collector would.
			time.Sleep(300 * time.Millisecond)
			return okFacet(model.FacetCron), nil
		},
	}

	start := time.Now()
	results := Run(context.Background(), []Collector{c}, 20*time.Millisecond)
	elapsed := time.Since(start)

	if elapsed > 150*time.Millisecond {
		t.Fatalf("Run blocked for %v waiting on a hanging collector", elapsed)
	}
	f := results[model.FacetCron]
	if f.Status != model.FacetDegraded || !strings.Contains(f.Err, "timed out") {
		t.Fatalf("got %+v, want a degraded timeout facet", f)
	}
}

func TestRun_RunsCollectorsInParallel(t *testing.T) {
	const n = 5
	collectors := make([]Collector, 0, n)
	for i := 0; i < n; i++ {
		kind := model.FacetKind(fmt.Sprintf("k%d", i))
		collectors = append(collectors, &fakeCollector{
			kind:      kind,
			available: true,
			collect: func(ctx context.Context) (model.Facet, error) {
				time.Sleep(50 * time.Millisecond)
				return okFacet(kind), nil
			},
		})
	}

	start := time.Now()
	results := Run(context.Background(), collectors, time.Second)
	elapsed := time.Since(start)

	if elapsed > 150*time.Millisecond {
		t.Fatalf("collectors did not run in parallel: took %v for %d collectors sleeping 50ms each", elapsed, n)
	}
	if len(results) != n {
		t.Fatalf("got %d results, want %d", len(results), n)
	}
}

// itemFacet is an ok facet carrying one identifiable item, so a test
// can tell which of two same-kind collectors produced a result.
func itemFacet(t *testing.T, kind model.FacetKind, key model.ItemKey) model.Facet {
	t.Helper()
	items := []model.Item{{Key: key, Attrs: map[string]string{"name": string(key)}}}
	digest, err := model.DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems(%q): %v", key, err)
	}
	return model.Facet{
		Kind:        kind,
		Status:      model.FacetOK,
		Items:       items,
		Digest:      digest,
		CollectedAt: time.Now().UTC(),
	}
}

// TestRun_SameKindCollectors covers the dpkg/RPM shape: two collectors
// claiming model.FacetPackages. Run resolves the kind by availability
// rather than by position in the slice, and refuses to pick when two
// are available — silently returning one backend's inventory as if it
// were the whole box's would invent a package removal per package.
func TestRun_SameKindCollectors(t *testing.T) {
	const kind = model.FacetPackages

	tests := []struct {
		name       string
		availableA bool
		availableB bool
		wantStatus model.FacetStatus
		wantKey    model.ItemKey // the item key expected, when a collector ran
		wantErr    string        // substring expected in Facet.Err, when degraded
	}{
		{
			name:       "neither available",
			wantStatus: model.FacetUnavailable,
		},
		{
			name:       "only first available",
			availableA: true,
			wantStatus: model.FacetOK,
			wantKey:    "pkg:dpkg:nginx",
		},
		{
			name:       "only second available",
			availableB: true,
			wantStatus: model.FacetOK,
			wantKey:    "pkg:rpm:nginx",
		},
		{
			name:       "both available",
			availableA: true,
			availableB: true,
			wantStatus: model.FacetDegraded,
			wantErr:    "2 collectors claim facet packages",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &fakeCollector{
				kind:      kind,
				available: tt.availableA,
				collect: func(ctx context.Context) (model.Facet, error) {
					return itemFacet(t, kind, "pkg:dpkg:nginx"), nil
				},
			}
			b := &fakeCollector{
				kind:      kind,
				available: tt.availableB,
				collect: func(ctx context.Context) (model.Facet, error) {
					return itemFacet(t, kind, "pkg:rpm:nginx"), nil
				},
			}

			// Both orders, because the bug this guards against was
			// exactly an order dependency: whichever collector the
			// loop reached last won the map slot.
			for _, order := range [][]Collector{{a, b}, {b, a}} {
				results := Run(context.Background(), order, 50*time.Millisecond)

				if len(results) != 1 {
					t.Fatalf("got %d facets, want exactly 1 for one kind", len(results))
				}
				f := results[kind]
				if f.Status != tt.wantStatus {
					t.Fatalf("status = %v, want %v (facet %+v)", f.Status, tt.wantStatus, f)
				}
				if tt.wantErr != "" && !strings.Contains(f.Err, tt.wantErr) {
					t.Fatalf("Err = %q, want it to contain %q", f.Err, tt.wantErr)
				}
				if tt.wantKey != "" {
					if len(f.Items) != 1 || f.Items[0].Key != tt.wantKey {
						t.Fatalf("items = %+v, want the single item %q", f.Items, tt.wantKey)
					}
				}
				if tt.wantStatus == model.FacetDegraded && len(f.Items) != 0 {
					t.Fatalf("items = %+v, want none: a conflicted facet must not report a partial inventory", f.Items)
				}
			}
		})
	}
}
