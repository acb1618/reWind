package diff

import (
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestApply_ReplaysEachTransitionShape(t *testing.T) {
	tests := []struct {
		name          string
		before, after model.Facet
	}{
		{
			"a creation",
			facet(t, model.FacetPorts),
			facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0",
				"port", "22", "bind_class", "public", "process", "sshd")),
		},
		{
			"a deletion",
			facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0",
				"port", "22", "bind_class", "public", "process", "sshd")),
			facet(t, model.FacetPorts),
		},
		{
			"a modification",
			facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
				"port", "80", "bind_class", "public", "process", "nginx")),
			facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
				"port", "80", "bind_class", "public", "process", "python3")),
		},
		{
			"several items at once",
			facet(t, model.FacetPorts,
				item("port:tcp:0.0.0.0:22", "proto", "tcp", "address", "0.0.0.0", "port", "22", "bind_class", "public", "process", "sshd"),
				item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0", "port", "80", "bind_class", "public", "process", "nginx")),
			facet(t, model.FacetPorts,
				item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0", "port", "80", "bind_class", "public", "process", "caddy"),
				item("port:tcp:0.0.0.0:443", "proto", "tcp", "address", "0.0.0.0", "port", "443", "bind_class", "public", "process", "caddy")),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changes := diffFacets(t, tt.before, tt.after)

			got, err := Apply(tt.before, changes, DirectionForward)
			if err != nil {
				t.Fatalf("Apply forward: %v", err)
			}
			if !SameItems(got, tt.after) {
				t.Errorf("replaying the diff did not reproduce the later facet:\ngot  %v\nwant %v", got.Items, tt.after.Items)
			}
			if got.Digest != tt.after.Digest {
				t.Errorf("digest = %s, want %s", got.Digest, tt.after.Digest)
			}

			// And back again: this is the shape a revert computes.
			back, err := Apply(got, changes, DirectionReverse)
			if err != nil {
				t.Fatalf("Apply reverse: %v", err)
			}
			if !SameItems(back, tt.before) {
				t.Errorf("undoing the diff did not reproduce the earlier facet:\ngot  %v\nwant %v", back.Items, tt.before.Items)
			}
			if back.Digest != tt.before.Digest {
				t.Errorf("digest after undo = %s, want %s", back.Digest, tt.before.Digest)
			}
		})
	}
}

// TestApply_RefusesOnDrift is the check that makes a revert safe: the
// world moved after the change was computed, and applying anyway would
// overwrite whatever moved it.
func TestApply_RefusesOnDrift(t *testing.T) {
	before := facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
		"port", "80", "bind_class", "public", "process", "nginx"))
	after := facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
		"port", "80", "bind_class", "public", "process", "python3"))
	changes := diffFacets(t, before, after)

	// Someone else changed it again in the meantime.
	drifted := facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
		"port", "80", "bind_class", "public", "process", "caddy"))

	if _, err := Apply(drifted, changes, DirectionForward); !errors.Is(err, ErrDrift) {
		t.Fatalf("err = %v, want ErrDrift", err)
	}
}

func TestApply_Errors(t *testing.T) {
	port := item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
		"port", "80", "bind_class", "public", "process", "nginx")

	tests := []struct {
		name    string
		facet   model.Facet
		change  model.Change
		wantErr error
	}{
		{
			name:  "a change for another facet",
			facet: facet(t, model.FacetPorts, port),
			change: model.Change{
				Facet: model.FacetServices, Subject: "unit:nginx.service",
				Before: model.Attrs{}, After: model.Attrs{"active": "active"},
			},
			wantErr: ErrFacetMismatch,
		},
		{
			name:  "modifying something that is not there",
			facet: facet(t, model.FacetPorts),
			change: model.Change{
				Facet: model.FacetPorts, Subject: port.Key,
				Before: port.Attrs, After: model.Attrs{"process": "caddy"},
			},
			wantErr: ErrItemMissing,
		},
		{
			name:  "deleting something that is not there",
			facet: facet(t, model.FacetPorts),
			change: model.Change{
				Facet: model.FacetPorts, Subject: port.Key, Before: port.Attrs, After: nil,
			},
			wantErr: ErrItemMissing,
		},
		{
			name:  "creating something that already exists",
			facet: facet(t, model.FacetPorts, port),
			change: model.Change{
				Facet: model.FacetPorts, Subject: port.Key, Before: nil, After: port.Attrs,
			},
			wantErr: ErrItemExists,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Apply(tt.facet, []model.Change{tt.change}, DirectionForward); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// TestApply_DoesNotMutateItsInput matters because a revert planner will
// call Apply speculatively to work out what a change set would do.
func TestApply_DoesNotMutateItsInput(t *testing.T) {
	before := facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
		"port", "80", "bind_class", "public", "process", "nginx"))
	after := facet(t, model.FacetPorts, item("port:tcp:0.0.0.0:80", "proto", "tcp", "address", "0.0.0.0",
		"port", "80", "bind_class", "public", "process", "python3"))
	changes := diffFacets(t, before, after)

	digestBefore := before.Digest
	if _, err := Apply(before, changes, DirectionForward); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if before.Digest != digestBefore {
		t.Error("Apply changed the facet it was given")
	}
	if got := before.Items[0].Attrs["process"]; got != "nginx" {
		t.Errorf("Apply mutated an input item's attributes: process = %q", got)
	}
}

// TestApply_ClearsContents: Apply has no file bytes to place — the
// differ never sees any — and leaving a stale Contents slice attached
// would trip the store's item-to-blob accounting rule.
func TestApply_ClearsContents(t *testing.T) {
	f := facet(t, model.FacetConfigs)
	got, err := Apply(f, nil, DirectionForward)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got.Contents != nil {
		t.Error("Apply returned a facet carrying stored content")
	}
}
