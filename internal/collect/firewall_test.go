package collect

import (
	"context"
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func lookPathOnly(found ...string) lookPathFunc {
	set := make(map[string]bool, len(found))
	for _, f := range found {
		set[f] = true
	}
	return func(name string) (string, error) {
		if set[name] {
			return "/usr/sbin/" + name, nil
		}
		return "", errors.New("not found")
	}
}

func TestFirewallCollector_Available(t *testing.T) {
	tests := []struct {
		name     string
		lookPath lookPathFunc
		want     bool
	}{
		{"nft", lookPathOnly("nft"), true},
		{"iptables", lookPathOnly("iptables-save"), true},
		{"ufw", lookPathOnly("ufw"), true},
		{"none", lookPathOnly(), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &FirewallCollector{lookPath: tt.lookPath}
			if got := c.Available(); got != tt.want {
				t.Fatalf("Available() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFirewallCollector_PrefersNft(t *testing.T) {
	nftOut := readFixture(t, "testdata/nft-list-ruleset.txt")
	c := &FirewallCollector{
		exec:     fixtureExec(t, map[string][]byte{argKey("nft", "list", "ruleset"): nftOut}),
		lookPath: lookPathOnly("nft", "iptables-save", "ufw"),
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

	got := itemsByKey(f)
	if got["fw:backend"].Attrs["backend"] != "nft" {
		t.Fatalf("backend = %q, want nft", got["fw:backend"].Attrs["backend"])
	}
	want := model.ItemKey("fw:nft:inet/filter:input:0")
	it, ok := got[want]
	if !ok {
		t.Fatalf("missing item %s (items=%v)", want, got)
	}
	if it.Attrs["rule"] != "tcp dport 22 accept" {
		t.Fatalf("rule = %q, want %q", it.Attrs["rule"], "tcp dport 22 accept")
	}

	f2, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("second Collect: %v", err)
	}
	if f.Digest != f2.Digest {
		t.Fatalf("digest not stable across identical collections: %s != %s", f.Digest, f2.Digest)
	}
}

func TestFirewallCollector_FallsBackToIptables(t *testing.T) {
	v4 := readFixture(t, "testdata/iptables-save.txt")
	v6 := readFixture(t, "testdata/ip6tables-save.txt")
	c := &FirewallCollector{
		exec: fixtureExec(t, map[string][]byte{
			argKey("iptables-save"):  v4,
			argKey("ip6tables-save"): v6,
		}),
		lookPath: lookPathOnly("iptables-save", "ip6tables-save", "ufw"),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}

	got := itemsByKey(f)
	if got["fw:backend"].Attrs["backend"] != "iptables" {
		t.Fatalf("backend = %q, want iptables", got["fw:backend"].Attrs["backend"])
	}
	if _, ok := got["fw:iptables:filter:INPUT:0"]; !ok {
		t.Fatalf("missing ipv4 rule item (items=%v)", got)
	}
	if _, ok := got["fw:ip6tables:filter:INPUT:0"]; !ok {
		t.Fatalf("missing ipv6 rule item (items=%v)", got)
	}
}

func TestFirewallCollector_FallsBackToUfw(t *testing.T) {
	out := readFixture(t, "testdata/ufw-status-numbered.txt")
	c := &FirewallCollector{
		exec:     fixtureExec(t, map[string][]byte{argKey("ufw", "status", "numbered"): out}),
		lookPath: lookPathOnly("ufw"),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}

	got := itemsByKey(f)
	if got["fw:backend"].Attrs["backend"] != "ufw" {
		t.Fatalf("backend = %q, want ufw", got["fw:backend"].Attrs["backend"])
	}
	if got["fw:ufw:1"].Attrs["rule"] != "22/tcp ALLOW IN Anywhere" {
		t.Fatalf("rule 1 = %q", got["fw:ufw:1"].Attrs["rule"])
	}
}

func TestFirewallCollector_RawFallbackWhenNoRulesParsed(t *testing.T) {
	c := &FirewallCollector{
		exec:     fixtureExec(t, map[string][]byte{argKey("ufw", "status", "numbered"): []byte("Status: inactive\n")}),
		lookPath: lookPathOnly("ufw"),
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	got := itemsByKey(f)
	raw, ok := got["fw:raw:ufw"]
	if !ok {
		t.Fatalf("expected raw fallback item, got %v", got)
	}
	if raw.Attrs["raw"] != "Status: inactive\n" {
		t.Fatalf("raw = %q", raw.Attrs["raw"])
	}
}

func itemsByKey(f model.Facet) map[model.ItemKey]model.Item {
	m := make(map[model.ItemKey]model.Item, len(f.Items))
	for _, it := range f.Items {
		m[it.Key] = it
	}
	return m
}

// TestFirewallCollector_ChainPolicies pins the item a default-policy
// flip depends on. Without it, changing INPUT from DROP to ACCEPT
// leaves every rule item byte-identical and the diff reports nothing.
func TestFirewallCollector_ChainPolicies(t *testing.T) {
	tests := []struct {
		name     string
		collect  func(t *testing.T) model.Facet
		wantKey  model.ItemKey
		wantAttr string
	}{
		{
			name: "nft base chain header",
			collect: func(t *testing.T) model.Facet {
				t.Helper()
				out := readFixture(t, "testdata/nft-list-ruleset.txt")
				c := &FirewallCollector{
					exec:     fixtureExec(t, map[string][]byte{argKey("nft", "list", "ruleset"): out}),
					lookPath: lookPathOnly("nft"),
				}
				return collectOrFail(t, c)
			},
			wantKey:  "fw:policy:nft:inet/filter:input",
			wantAttr: "drop",
		},
		{
			name: "nft chain with no rules of its own",
			collect: func(t *testing.T) model.Facet {
				t.Helper()
				out := readFixture(t, "testdata/nft-list-ruleset.txt")
				c := &FirewallCollector{
					exec:     fixtureExec(t, map[string][]byte{argKey("nft", "list", "ruleset"): out}),
					lookPath: lookPathOnly("nft"),
				}
				return collectOrFail(t, c)
			},
			wantKey:  "fw:policy:nft:inet/filter:forward",
			wantAttr: "drop",
		},
		{
			name: "iptables chain declaration",
			collect: func(t *testing.T) model.Facet {
				t.Helper()
				v4 := readFixture(t, "testdata/iptables-save.txt")
				c := &FirewallCollector{
					exec:     fixtureExec(t, map[string][]byte{argKey("iptables-save"): v4}),
					lookPath: lookPathOnly("iptables-save"),
				}
				return collectOrFail(t, c)
			},
			wantKey: "fw:policy:iptables:filter:INPUT",
			// Lowercased on purpose: iptables says ACCEPT, nft says
			// accept, and the severity table matches one exact value.
			wantAttr: "accept",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := itemsByKey(tt.collect(t))
			it, ok := got[tt.wantKey]
			if !ok {
				t.Fatalf("missing policy item %s (items=%v)", tt.wantKey, got)
			}
			if it.Attrs["policy"] != tt.wantAttr {
				t.Errorf("policy = %q, want %q", it.Attrs["policy"], tt.wantAttr)
			}
		})
	}
}

// TestFirewallCollector_PolicyItemsDoNotSuppressRawFallback keeps the
// raw blob's trigger tied to rules. A backend whose rules we could not
// parse still yields policy items, and counting those as rules would
// silently drop the fallback the diff falls back on.
func TestFirewallCollector_PolicyItemsDoNotSuppressRawFallback(t *testing.T) {
	const onlyPolicies = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
	c := &FirewallCollector{
		exec:     fixtureExec(t, map[string][]byte{argKey("iptables-save"): []byte(onlyPolicies)}),
		lookPath: lookPathOnly("iptables-save"),
	}

	got := itemsByKey(collectOrFail(t, c))
	if _, ok := got["fw:policy:iptables:filter:INPUT"]; !ok {
		t.Fatalf("missing policy item (items=%v)", got)
	}
	if _, ok := got["fw:raw:iptables"]; !ok {
		t.Fatalf("expected raw fallback alongside the policy item, got %v", got)
	}
}

func collectOrFail(t *testing.T, c *FirewallCollector) model.Facet {
	t.Helper()
	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
	return f
}
