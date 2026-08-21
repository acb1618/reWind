package diff

import (
	"errors"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// TestDiff_RejectsSnapshotsThatCannotBeCompared covers the only cases
// where the differ returns an error rather than a result. Everything
// else degrades: an unobservable facet is a reported condition, not a
// failure.
func TestDiff_RejectsSnapshotsThatCannotBeCompared(t *testing.T) {
	base := func(t *testing.T) model.Snapshot {
		return snap(t, facet(t, model.FacetPorts))
	}

	tests := []struct {
		name   string
		mutate func(s model.Snapshot) model.Snapshot
		reason string
	}{
		{
			name: "a different machine",
			mutate: func(s model.Snapshot) model.Snapshot {
				s.Host.MachineID = "m2"
				return s
			},
			reason: "diffing across a restored store or a reinstall produces pure noise",
		},
		{
			name: "a different schema version",
			mutate: func(s model.Snapshot) model.Snapshot {
				s.SchemaVer = model.SchemaVersion + 1
				return s
			},
			reason: "attribute vocabularies are not comparable across schema versions",
		},
		{
			name: "the arguments the wrong way round",
			mutate: func(s model.Snapshot) model.Snapshot {
				s.TakenAt = s.TakenAt.Add(-time.Hour)
				return s
			},
			reason: "a caller that swapped its arguments should hear about it",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DiffReport(base(t), tt.mutate(base(t)))
			if !errors.Is(err, ErrNotComparable) {
				t.Fatalf("err = %v, want ErrNotComparable (%s)", err, tt.reason)
			}
		})
	}
}

// TestDiff_RebootIsANoteNotAnError: a reboot is not a reason to refuse
// a diff, but it does explain the service and port churn that follows,
// and the narrator should be able to lead with it.
func TestDiff_RebootIsANoteNotAnError(t *testing.T) {
	before := snap(t, facet(t, model.FacetPorts))
	after := snap(t, facet(t, model.FacetPorts))
	after.Host.BootID = "b2"

	report, err := DiffReport(before, after)
	if err != nil {
		t.Fatalf("DiffReport: %v", err)
	}
	if len(report.Notes) != 1 {
		t.Fatalf("notes = %v, want one note about the reboot", report.Notes)
	}
}

// TestDiff_AssignsStableIDs pins the ordering contract. Change.ID is a
// user-facing handle for `revert --change 3`, so it is derived from
// identity alone — never from severity, which an escalator can retune.
func TestDiff_AssignsStableIDs(t *testing.T) {
	before := facet(t, model.FacetPorts,
		item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22", "bind_class", "public", "process", "sshd"))
	after := facet(t, model.FacetPorts,
		item("port:tcp:0.0.0.0:6379", "proto", "tcp", "address", "0.0.0.0", "port", "6379", "bind_class", "public", "process", "redis-server"),
		item("port:tcp:127.0.0.1:631", "proto", "tcp", "address", "127.0.0.1", "port", "631", "bind_class", "loopback", "process", "cupsd"))

	changes := diffFacets(t, before, after)
	if len(changes) != 3 {
		t.Fatalf("got %v, want three changes", kindsOf(changes))
	}
	for i, c := range changes {
		if c.ID != i+1 {
			t.Errorf("change %d has id %d", i, c.ID)
		}
	}
	// Sorted by subject within the facet, not by severity: the
	// loopback port (LOW) sorts before the public one (CRITICAL)
	// because "127.0.0.1" sorts after "0.0.0.0" — which is precisely
	// the point. Severity is a display concern.
	wantSubjects := []model.ItemKey{
		"port:tcp:0.0.0.0:22", "port:tcp:0.0.0.0:6379", "port:tcp:127.0.0.1:631",
	}
	for i, want := range wantSubjects {
		if changes[i].Subject != want {
			t.Errorf("change %d subject = %q, want %q", i+1, changes[i].Subject, want)
		}
	}
}

// TestDiff_CarriesEvidence: a change has to be auditable, and the
// revert engine's drift check needs the facet digests it was derived
// from.
func TestDiff_CarriesEvidence(t *testing.T) {
	before := facet(t, model.FacetPorts)
	after := facet(t, model.FacetPorts,
		item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22", "bind_class", "public", "process", "sshd"))

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Evidence.FromDigest != before.Digest {
		t.Errorf("FromDigest = %q, want %q", c.Evidence.FromDigest, before.Digest)
	}
	if c.Evidence.ToDigest != after.Digest {
		t.Errorf("ToDigest = %q, want %q", c.Evidence.ToDigest, after.Digest)
	}
}

// TestDiff_SanitizesRenderedSubjects is a security control, not
// formatting: a filename under a watched directory is attacker-chosen,
// and a firewall rule is text straight off the wire. Both reach a
// terminal through Display.
func TestDiff_SanitizesRenderedSubjects(t *testing.T) {
	evil := "/etc/nginx/\x1b[2Jconf"
	before := facet(t, model.FacetConfigs)
	after := facet(t, model.FacetConfigs,
		item("config:file:"+evil, "type", "file", "mode", "0644", "uid", "0", "gid", "0", "size", "1",
			model.AttrSHA256, "aaa", model.AttrStorage, model.StorageContent,
			model.AttrStoredSHA256, "aaa", model.AttrRedactedLines, "0"))

	c := onlyChange(t, diffFacets(t, before, after))
	for _, r := range c.Display {
		if r == 0x1b {
			t.Fatalf("an escape sequence survived into Display: %q", c.Display)
		}
	}
}

// TestDiff_EmptyAgainstEmpty is the degenerate case: two snapshots with
// no facets at all must not error.
func TestDiff_EmptyAgainstEmpty(t *testing.T) {
	changes, err := Diff(snap(t), snap(t))
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(changes) != 0 {
		t.Fatalf("got %v, want nothing", kindsOf(changes))
	}
}
