package collect

import (
	"context"
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestServicesCollector_Available(t *testing.T) {
	tests := []struct {
		name     string
		lookPath lookPathFunc
		want     bool
	}{
		{"found", alwaysFound, true},
		{"missing", func(string) (string, error) { return "", errors.New("not found") }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &ServicesCollector{lookPath: tt.lookPath}
			if got := c.Available(); got != tt.want {
				t.Fatalf("Available() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestServicesCollector_Collect(t *testing.T) {
	unitsOut := readFixture(t, "testdata/systemctl-list-units.json")
	filesOut := readFixture(t, "testdata/systemctl-list-unit-files.json")

	c := &ServicesCollector{
		exec: fixtureExec(t, map[string][]byte{
			argKey("systemctl", "list-units", "--type=service", "--all", "-o", "json"): unitsOut,
			argKey("systemctl", "list-unit-files", "--type=service", "-o", "json"):     filesOut,
		}),
		lookPath: alwaysFound,
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetOK {
		t.Fatalf("status = %v, want ok (err=%q)", f.Status, f.Err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}

	got := make(map[model.ItemKey]model.Attrs, len(f.Items))
	for _, it := range f.Items {
		got[it.Key] = it.Attrs
	}

	want := map[model.ItemKey]model.Attrs{
		"unit:sshd.service":      {"load": "loaded", "active": "active", "sub": "running", "enabled": "enabled"},
		"unit:cron.service":      {"load": "loaded", "active": "active", "sub": "running", "enabled": "enabled"},
		"unit:bluetooth.service": {"load": "loaded", "active": "inactive", "sub": "dead", "enabled": "disabled"},
		// rescue.service only appears in list-unit-files: runtime
		// fields must still be present, filled with "".
		"unit:rescue.service": {"load": "", "active": "", "sub": "", "enabled": "static"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d items, want %d (items=%v)", len(got), len(want), got)
	}
	for key, wantAttrs := range want {
		gotAttrs, ok := got[key]
		if !ok {
			t.Errorf("missing item %s", key)
			continue
		}
		for ak, av := range wantAttrs {
			if gotAttrs[ak] != av {
				t.Errorf("%s[%s] = %q, want %q", key, ak, gotAttrs[ak], av)
			}
		}
	}

	f2, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	if f.Digest != f2.Digest {
		t.Fatalf("digest not stable across identical collections: %s != %s", f.Digest, f2.Digest)
	}
}

func TestServicesCollector_ListUnitsFailureDegradesButKeepsUnitFileData(t *testing.T) {
	filesOut := readFixture(t, "testdata/systemctl-list-unit-files.json")

	c := &ServicesCollector{
		exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "list-units" {
				return nil, errors.New("exit status 1")
			}
			return filesOut, nil
		},
		lookPath: alwaysFound,
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetDegraded {
		t.Fatalf("status = %v, want degraded", f.Status)
	}
	if len(f.Items) == 0 {
		t.Fatalf("got 0 items, want unit-file data to survive a list-units failure")
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
}
