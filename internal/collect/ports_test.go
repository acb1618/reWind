package collect

import (
	"context"
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestPortsCollector_Available(t *testing.T) {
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
			c := &PortsCollector{lookPath: tt.lookPath}
			if got := c.Available(); got != tt.want {
				t.Fatalf("Available() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPortsCollector_Collect(t *testing.T) {
	out := readFixture(t, "testdata/ss-tulpnH.txt")
	c := &PortsCollector{
		exec:     fixtureExec(t, map[string][]byte{argKey("ss", "-tulpnH"): out}),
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

	got := make(map[model.ItemKey]model.Item, len(f.Items))
	for _, it := range f.Items {
		got[it.Key] = it
	}

	tests := []struct {
		key        model.ItemKey
		bindClass  string
		process    string
		wantPid    string
		wantNoMeta bool
	}{
		{"port:tcp:127.0.0.1:631", "loopback", "cupsd", "111", false},
		{"port:tcp:0.0.0.0:22", "public", "sshd", "222", false},
		{"port:tcp::::22", "public", "sshd", "222", false},
		{"port:tcp:192.168.1.5:6379", "private", "redis-server", "333", false},
		{"port:udp:0.0.0.0:68", "public", "dhclient", "444", false},
	}
	if len(got) != len(tests) {
		t.Fatalf("got %d items, want %d (items=%v)", len(got), len(tests), got)
	}
	for _, tt := range tests {
		it, ok := got[tt.key]
		if !ok {
			t.Errorf("missing item %s", tt.key)
			continue
		}
		if it.Attrs["bind_class"] != tt.bindClass {
			t.Errorf("%s bind_class = %q, want %q", tt.key, it.Attrs["bind_class"], tt.bindClass)
		}
		if it.Attrs["process"] != tt.process {
			t.Errorf("%s process = %q, want %q", tt.key, it.Attrs["process"], tt.process)
		}
		if it.Meta["pid"] != tt.wantPid {
			t.Errorf("%s meta pid = %q, want %q", tt.key, it.Meta["pid"], tt.wantPid)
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

func TestPortsCollector_PidExcludedFromDigest(t *testing.T) {
	// Pids are volatile (Meta), so two facets differing only in pid
	// must digest identically.
	base := readFixture(t, "testdata/ss-tulpnH.txt")
	c1 := &PortsCollector{exec: fixtureExec(t, map[string][]byte{argKey("ss", "-tulpnH"): base}), lookPath: alwaysFound}
	f1, err := c1.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	changedPid := []byte(`tcp   LISTEN 0      128        127.0.0.1:631        0.0.0.0:*    users:(("cupsd",pid=999,fd=6))
tcp   LISTEN 0      128            0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=222,fd=3))
tcp   LISTEN 0      128               [::]:22           [::]:*    users:(("sshd",pid=222,fd=4))
tcp   LISTEN 0      511      192.168.1.5:6379        0.0.0.0:*    users:(("redis-server",pid=333,fd=6))
udp   UNCONN 0      0              0.0.0.0:68        0.0.0.0:*    users:(("dhclient",pid=444,fd=6))
`)
	c2 := &PortsCollector{exec: fixtureExec(t, map[string][]byte{argKey("ss", "-tulpnH"): changedPid}), lookPath: alwaysFound}
	f2, err := c2.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if f1.Digest != f2.Digest {
		t.Fatalf("digest changed when only pid changed: %s != %s", f1.Digest, f2.Digest)
	}
}
