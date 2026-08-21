package model

import (
	"strings"
	"testing"
	"time"
)

func hex64() string { return strings.Repeat("a", 64) }
func hex40() string { return strings.Repeat("a", 40) }

func TestValidateItem(t *testing.T) {
	tests := []struct {
		name    string
		item    Item
		wantErr bool
	}{
		{"valid", Item{Key: "a", Attrs: Attrs{}}, false},
		{"empty key", Item{Key: "", Attrs: Attrs{}}, true},
		{"nil attrs", Item{Key: "a"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateItem(tt.item)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateItem(%+v) error = %v, wantErr %v", tt.item, err, tt.wantErr)
			}
		})
	}
}

func validFacet() Facet {
	return Facet{
		Kind:        FacetPackages,
		Status:      FacetOK,
		Digest:      hex64(),
		Items:       []Item{{Key: "a", Attrs: Attrs{}}, {Key: "b", Attrs: Attrs{}}},
		CollectedAt: time.Now().UTC(),
		Duration:    time.Second,
	}
}

func TestValidateFacet(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(f Facet) Facet
		wantErr bool
	}{
		{"valid", func(f Facet) Facet { return f }, false},
		{"unknown kind", func(f Facet) Facet { f.Kind = "bogus"; return f }, true},
		{"unknown status", func(f Facet) Facet { f.Status = "bogus"; return f }, true},
		{"unsorted items", func(f Facet) Facet {
			f.Items = []Item{{Key: "b", Attrs: Attrs{}}, {Key: "a", Attrs: Attrs{}}}
			return f
		}, true},
		{"duplicate key", func(f Facet) Facet {
			f.Items = []Item{{Key: "a", Attrs: Attrs{}}, {Key: "a", Attrs: Attrs{}}}
			return f
		}, true},
		{"bad digest length when ok", func(f Facet) Facet { f.Digest = "short"; return f }, true},
		{"empty digest when degraded is fine", func(f Facet) Facet {
			f.Status = FacetDegraded
			f.Digest = ""
			f.Err = "timed out"
			return f
		}, false},
		{"non-utc collected at", func(f Facet) Facet {
			f.CollectedAt = time.Now()
			return f
		}, true},
		{"negative duration", func(f Facet) Facet { f.Duration = -1; return f }, true},
		{"degraded without err", func(f Facet) Facet { f.Status = FacetDegraded; f.Err = ""; return f }, true},
		{"ok with err set", func(f Facet) Facet { f.Err = "should not be set"; return f }, true},
		{"unavailable is fine", func(f Facet) Facet {
			f.Status = FacetUnavailable
			f.Digest = ""
			f.Items = nil
			return f
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.mutate(validFacet())
			err := ValidateFacet(f)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateFacet() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func validSnapshot() Snapshot {
	return Snapshot{
		TakenAt:   time.Now().UTC(),
		Trigger:   TriggerManual,
		SchemaVer: SchemaVersion,
		Facets: map[FacetKind]Facet{
			FacetPackages: validFacet(),
		},
	}
}

func TestValidateSnapshot(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(s Snapshot) Snapshot
		wantErr bool
	}{
		{"valid", func(s Snapshot) Snapshot { return s }, false},
		{"non-utc taken at", func(s Snapshot) Snapshot { s.TakenAt = time.Now(); return s }, true},
		{"unknown trigger", func(s Snapshot) Snapshot { s.Trigger = "bogus"; return s }, true},
		{"wrong schema version", func(s Snapshot) Snapshot { s.SchemaVer = 999; return s }, true},
		{"nil facets", func(s Snapshot) Snapshot { s.Facets = nil; return s }, true},
		{"valid sha1 id", func(s Snapshot) Snapshot { s.ID = SnapshotID(hex40()); return s }, false},
		{"valid sha256 id", func(s Snapshot) Snapshot { s.ID = SnapshotID(hex64()); return s }, false},
		{"invalid id", func(s Snapshot) Snapshot { s.ID = "not-hex"; return s }, true},
		{"invalid parent", func(s Snapshot) Snapshot { s.Parent = "not-hex"; return s }, true},
		{"facets map key mismatch", func(s Snapshot) Snapshot {
			s.Facets = map[FacetKind]Facet{FacetServices: validFacet()}
			return s
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.mutate(validSnapshot())
			err := ValidateSnapshot(s)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateSnapshot() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateChange(t *testing.T) {
	tests := []struct {
		name    string
		change  Change
		wantErr bool
	}{
		{"valid", Change{Kind: "port.opened.public", Severity: SeverityCritical, Reversibility: ReversibilityRefused}, false},
		{"empty kind", Change{Kind: ""}, true},
		{"severity out of range", Change{Kind: "x", Severity: Severity(200)}, true},
		{"reversibility out of range", Change{Kind: "x", Reversibility: Reversibility(200)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateChange(tt.change)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateChange(%+v) error = %v, wantErr %v", tt.change, err, tt.wantErr)
			}
		})
	}
}
