package collect

import (
	"context"
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func alwaysFound(string) (string, error) { return "/usr/bin/x", nil }

func TestDpkgPackagesCollector_Available(t *testing.T) {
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
			c := &DpkgPackagesCollector{lookPath: tt.lookPath}
			if got := c.Available(); got != tt.want {
				t.Fatalf("Available() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDpkgPackagesCollector_Collect(t *testing.T) {
	dpkgOut := readFixture(t, "testdata/dpkg-query.tsv")
	snapOut := readFixture(t, "testdata/snap-list.txt")
	flatpakOut := readFixture(t, "testdata/flatpak-list.tsv")

	c := &DpkgPackagesCollector{
		exec: fixtureExec(t, map[string][]byte{
			argKey("dpkg-query", "-W", "-f", dpkgQueryFormat):                        dpkgOut,
			argKey("snap", "list"):                                                   snapOut,
			argKey("flatpak", "list", "--columns=application,version,branch,origin"): flatpakOut,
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
		"pkg:dpkg:bash":                   {"source": "dpkg", "version": "5.2.15-2+b2", "status": "install ok installed"},
		"pkg:dpkg:libc6":                  {"source": "dpkg", "version": "2.36-9+deb12u4", "status": "install ok installed"},
		"pkg:dpkg:vim":                    {"source": "dpkg", "version": "2:9.0.1378-2", "status": "install ok installed"},
		"pkg:dpkg:old-removed-pkg":        {"source": "dpkg", "version": "1.0-1", "status": "deinstall ok config-files"},
		"pkg:snap:core20":                 {"source": "snap", "version": "20230622", "revision": "1974"},
		"pkg:snap:lxd":                    {"source": "snap", "version": "5.19", "revision": "25922"},
		"pkg:flatpak:org.mozilla.firefox": {"source": "flatpak", "version": "118.0.1", "branch": "stable", "origin": "flathub"},
		"pkg:flatpak:com.spotify.Client":  {"source": "flatpak", "version": "", "branch": "stable", "origin": "flathub"},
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

func TestDpkgPackagesCollector_OptionalToolsSkippedWhenAbsent(t *testing.T) {
	dpkgOut := readFixture(t, "testdata/dpkg-query.tsv")

	c := &DpkgPackagesCollector{
		exec: fixtureExec(t, map[string][]byte{
			argKey("dpkg-query", "-W", "-f", dpkgQueryFormat): dpkgOut,
		}),
		lookPath: func(name string) (string, error) {
			if name == "dpkg-query" {
				return "/usr/bin/dpkg-query", nil
			}
			return "", errors.New("not found")
		},
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetOK {
		t.Fatalf("status = %v, want ok (err=%q)", f.Status, f.Err)
	}
	for _, it := range f.Items {
		if it.Attrs["source"] != "dpkg" {
			t.Errorf("unexpected non-dpkg item %s when snap/flatpak are absent", it.Key)
		}
	}
}

func TestDpkgPackagesCollector_DpkgFailureDegradesFacet(t *testing.T) {
	c := &DpkgPackagesCollector{
		exec:     fixtureExec(t, map[string][]byte{}), // no stub registered: any call fails the test via t.Fatalf
		lookPath: func(string) (string, error) { return "", errors.New("not found") },
	}
	// Override exec to actually return an error instead of failing the test,
	// since dpkg-query is the one command this collector always calls.
	c.exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return nil, errors.New("exit status 1")
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetDegraded {
		t.Fatalf("status = %v, want degraded", f.Status)
	}
	if len(f.Items) != 0 {
		t.Fatalf("got %d items, want 0 when dpkg-query fails outright", len(f.Items))
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
}

func TestRPMPackagesCollector_Stub(t *testing.T) {
	c := NewRPMPackagesCollector()
	if c.Available() {
		t.Fatalf("Available() = true, want false for the unimplemented rpm collector")
	}
	if _, err := c.Collect(context.Background()); err == nil {
		t.Fatalf("Collect() = nil error, want an explicit not-implemented error")
	}
}
