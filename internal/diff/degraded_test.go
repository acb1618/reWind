package diff

import (
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// The tests in this file cover what ADR-0001 Decision 5 calls "the
// single most likely source of alarming wrong output in the product":
// a collector that half-failed, whose missing items a naive set
// difference reads as deletions.
//
// If the services collector times out and returns 40 units instead of
// 300, the naive answer is that 260 services were removed. That output
// is worse than useless — it is a screen of false CRITICALs that
// teaches the operator to ignore the tool, and if it reached the
// revert engine it would propose starting services nobody stopped.

func servicesFacet(t *testing.T, status model.FacetStatus, units ...string) model.Facet {
	t.Helper()
	items := make([]model.Item, 0, len(units))
	for _, u := range units {
		items = append(items, item("unit:"+u, "load", "loaded", "active", "active", "sub", "running", "enabled", "enabled"))
	}
	return facetWithStatus(t, model.FacetServices, status, items...)
}

// TestDiff_DegradedFacetNeverProducesDeletions walks the full status
// matrix against each of the three transition shapes.
func TestDiff_DegradedFacetNeverProducesDeletions(t *testing.T) {
	statuses := []model.FacetStatus{model.FacetOK, model.FacetDegraded, model.FacetUnavailable}

	tests := []struct {
		name          string
		before, after []string
		deletionKind  bool
		additionKind  bool
	}{
		{name: "an item disappeared", before: []string{"a.service", "b.service"}, after: []string{"a.service"}, deletionKind: true},
		{name: "an item appeared", before: []string{"a.service"}, after: []string{"a.service", "b.service"}, additionKind: true},
	}

	for _, tt := range tests {
		for _, bs := range statuses {
			for _, as := range statuses {
				name := tt.name + "/" + string(bs) + "->" + string(as)
				t.Run(name, func(t *testing.T) {
					report, err := DiffReport(
						snap(t, servicesFacet(t, bs, tt.before...)),
						snap(t, servicesFacet(t, as, tt.after...)))
					if err != nil {
						t.Fatalf("DiffReport: %v", err)
					}

					bothOK := bs == model.FacetOK && as == model.FacetOK
					eitherUnavailable := bs == model.FacetUnavailable || as == model.FacetUnavailable

					switch {
					case eitherUnavailable:
						// Unavailable means Collect was never called.
						// Neither direction is evidence of anything.
						if len(report.Changes) != 0 {
							t.Fatalf("an unavailable facet produced %v", kindsOf(report.Changes))
						}
					case tt.deletionKind && !bothOK:
						if len(report.Changes) != 0 {
							t.Fatalf("a degraded facet produced a deletion: %v", kindsOf(report.Changes))
						}
						obs := observationFor(t, report, model.FacetServices)
						if !obs.DeletionsSuppressed || obs.SuppressedDeletions != 1 {
							t.Errorf("the suppressed deletion was not recorded: %+v", obs)
						}
					case tt.deletionKind:
						if len(report.Changes) != 1 || report.Changes[0].Kind != model.KindServiceRemoved {
							t.Fatalf("got %v, want one service.removed", kindsOf(report.Changes))
						}
					case tt.additionKind:
						// Additions survive degradation: a thing we
						// observed is evidence regardless of what we
						// missed.
						if len(report.Changes) != 1 || report.Changes[0].Kind != model.KindServiceAdded {
							t.Fatalf("got %v, want one service.added", kindsOf(report.Changes))
						}
					}
				})
			}
		}
	}
}

// TestDiff_UnavailableFacetProducesNoChanges is the refinement the ADR
// does not spell out but plainly implies. "Additions are still
// reported from a degraded facet" must not extend to an unavailable
// one: installing `ss` on a box that lacked it would otherwise
// fabricate a screenful of newly-opened ports, several of them
// CRITICAL, describing sockets that had been listening for a year.
func TestDiff_UnavailableFacetProducesNoChanges(t *testing.T) {
	ports := []model.Item{
		item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22", "bind_class", "public", "process", "sshd"),
		item("port:tcp:0.0.0.0:6379", "proto", "tcp", "address", "0.0.0.0", "port", "6379", "bind_class", "public", "process", "redis-server"),
	}
	before := facetWithStatus(t, model.FacetPorts, model.FacetUnavailable)
	after := facet(t, model.FacetPorts, ports...)

	report, err := DiffReport(snap(t, before), snap(t, after))
	if err != nil {
		t.Fatalf("DiffReport: %v", err)
	}
	if len(report.Changes) != 0 {
		t.Fatalf("installing the collector fabricated %v", kindsOf(report.Changes))
	}

	obs := observationFor(t, report, model.FacetPorts)
	if obs.Comparable {
		t.Error("the facet was reported as comparable")
	}
	if obs.Note == "" {
		t.Error("an incomparable facet must say so; silence is indistinguishable from 'nothing changed'")
	}
}

// TestDiff_AbsentFacetIsTreatedAsUnavailable: a snapshot taken before
// a collector existed has no facet at all, which is the same epistemic
// situation as unavailable.
func TestDiff_AbsentFacetIsTreatedAsUnavailable(t *testing.T) {
	before := snap(t)
	after := snap(t, facet(t, model.FacetPorts,
		item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22", "bind_class", "public", "process", "sshd")))

	report, err := DiffReport(before, after)
	if err != nil {
		t.Fatalf("DiffReport: %v", err)
	}
	if len(report.Changes) != 0 {
		t.Fatalf("an absent facet produced %v", kindsOf(report.Changes))
	}
	if observationFor(t, report, model.FacetPorts).Comparable {
		t.Error("an absent facet was reported as comparable")
	}
}

// TestDiff_BothUnavailableIsNotFlagged: a Debian box has no rpm, and
// that is not a fault worth telling anybody about.
func TestDiff_BothUnavailableIsNotFlagged(t *testing.T) {
	f := facetWithStatus(t, model.FacetPackages, model.FacetUnavailable)
	report, err := DiffReport(snap(t, f), snap(t, f))
	if err != nil {
		t.Fatalf("DiffReport: %v", err)
	}
	if note := observationFor(t, report, model.FacetPackages).Note; note != "" {
		t.Errorf("note = %q, want none for a facet that simply does not apply", note)
	}
}

// TestDiff_DegradedStillReportsModifications: only deletions are held
// back. An item present on both sides that changed was observed twice,
// and that is evidence.
func TestDiff_DegradedStillReportsModifications(t *testing.T) {
	before := facetWithStatus(t, model.FacetServices, model.FacetDegraded,
		item("unit:nginx.service", "load", "loaded", "active", "active", "sub", "running", "enabled", "enabled"))
	after := facetWithStatus(t, model.FacetServices, model.FacetDegraded,
		item("unit:nginx.service", "load", "loaded", "active", "inactive", "sub", "dead", "enabled", "enabled"))

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Kind != model.KindServiceStopped {
		t.Fatalf("kind = %q, want %q", c.Kind, model.KindServiceStopped)
	}
}

func observationFor(t *testing.T, report Report, kind model.FacetKind) FacetObservation {
	t.Helper()
	for _, o := range report.Facets {
		if o.Kind == kind {
			return o
		}
	}
	t.Fatalf("no observation recorded for facet %s", kind)
	return FacetObservation{}
}
