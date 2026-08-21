package diff

import (
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func ufwRule(n, rule string) model.Item {
	return item("fw:ufw:"+n, "rule", rule)
}

func ufwBackend() model.Item {
	return item("fw:backend", "backend", "ufw")
}

// TestFirewall_InsertingOneRuleReportsOneChange is the reason the
// firewall facet gets its own pairing. ufw keys rules by their number,
// so inserting at position 1 renumbers every rule below it, and a
// keyed set difference would report the entire ruleset as replaced.
func TestFirewall_InsertingOneRuleReportsOneChange(t *testing.T) {
	before := facet(t, model.FacetFirewall, ufwBackend(),
		ufwRule("1", "22/tcp ALLOW IN Anywhere"),
		ufwRule("2", "80/tcp ALLOW IN Anywhere"),
		ufwRule("3", "443/tcp ALLOW IN Anywhere"))
	after := facet(t, model.FacetFirewall, ufwBackend(),
		ufwRule("1", "6379/tcp ALLOW IN Anywhere"),
		ufwRule("2", "22/tcp ALLOW IN Anywhere"),
		ufwRule("3", "80/tcp ALLOW IN Anywhere"),
		ufwRule("4", "443/tcp ALLOW IN Anywhere"))

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Kind != model.KindFirewallRuleAdded {
		t.Fatalf("kind = %q, want %q", c.Kind, model.KindFirewallRuleAdded)
	}
	if got := c.After["rule"]; got != "6379/tcp ALLOW IN Anywhere" {
		t.Errorf("reported rule = %q, want the inserted one", got)
	}
}

// TestFirewall_ReorderingIsReported is the other half of that story.
// Content pairing must silence a renumbering, but it must NOT silence
// a genuine reordering: a firewall matches first rule wins, so
// swapping an allow above a deny changes what the box does.
func TestFirewall_ReorderingIsReported(t *testing.T) {
	before := facet(t, model.FacetFirewall, ufwBackend(),
		ufwRule("1", "22/tcp DENY IN 10.0.0.0/8"),
		ufwRule("2", "22/tcp ALLOW IN Anywhere"))
	after := facet(t, model.FacetFirewall, ufwBackend(),
		ufwRule("1", "22/tcp ALLOW IN Anywhere"),
		ufwRule("2", "22/tcp DENY IN 10.0.0.0/8"))

	changes := diffFacets(t, before, after)
	if len(changes) == 0 {
		t.Fatal("a reordering reported nothing; first match wins, so this changed what the firewall does")
	}
	for _, c := range changes {
		if c.Kind != model.KindFirewallRulesReordered {
			t.Errorf("kind = %q, want %q", c.Kind, model.KindFirewallRulesReordered)
		}
	}
}

// TestFirewall_FlushCollapsesToOneChange: an operator whose firewall
// was emptied needs one CRITICAL line, not two hundred removals.
func TestFirewall_FlushCollapsesToOneChange(t *testing.T) {
	before := facet(t, model.FacetFirewall, ufwBackend(),
		ufwRule("1", "22/tcp ALLOW IN Anywhere"),
		ufwRule("2", "80/tcp ALLOW IN Anywhere"),
		ufwRule("3", "443/tcp ALLOW IN Anywhere"))
	after := facet(t, model.FacetFirewall, ufwBackend())

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Kind != model.KindFirewallFlushed {
		t.Fatalf("kind = %q, want %q", c.Kind, model.KindFirewallFlushed)
	}
	if c.Severity != model.SeverityCritical {
		t.Errorf("severity = %v, want critical", c.Severity)
	}
	if got := c.Before["rule_count"]; got != "3" {
		t.Errorf("rule_count before = %q, want 3", got)
	}
}

// TestFirewall_BackendSwitchCollapsesRuleChurn: installing nft on an
// iptables box removes every iptables item and adds every nft one.
// Reporting that faithfully is accurate and useless.
func TestFirewall_BackendSwitchCollapsesRuleChurn(t *testing.T) {
	before := facet(t, model.FacetFirewall,
		item("fw:backend", "backend", "iptables"),
		item("fw:iptables:filter:INPUT:0", "table", "filter", "chain", "INPUT", "rule", "-A INPUT -p tcp --dport 22 -j ACCEPT"),
		item("fw:iptables:filter:INPUT:1", "table", "filter", "chain", "INPUT", "rule", "-A INPUT -j DROP"))
	after := facet(t, model.FacetFirewall,
		item("fw:backend", "backend", "nft"),
		item("fw:nft:inet/filter:input:0", "table", "inet/filter", "chain", "input", "rule", "tcp dport 22 accept"),
		item("fw:nft:inet/filter:input:1", "table", "inet/filter", "chain", "input", "rule", "drop"))

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Kind != model.KindFirewallBackendChanged {
		t.Fatalf("kind = %q, want %q", c.Kind, model.KindFirewallBackendChanged)
	}
}

// TestFirewall_RawBlobIsLowFidelity: the one sanctioned place raw text
// survives, and it must say so rather than pretend to rule-level detail.
func TestFirewall_RawBlobIsLowFidelity(t *testing.T) {
	before := facet(t, model.FacetFirewall,
		item("fw:backend", "backend", "ufw"),
		item("fw:raw:ufw", "backend", "ufw", "raw", "Status: inactive\n"))
	after := facet(t, model.FacetFirewall,
		item("fw:backend", "backend", "ufw"),
		item("fw:raw:ufw", "backend", "ufw", "raw", "Status: active\n"))

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Kind != model.KindFirewallRulesetChanged {
		t.Fatalf("kind = %q, want %q", c.Kind, model.KindFirewallRulesetChanged)
	}
}

// TestFirewall_UFWRulesAreSafeAndOthersAreNot pins the demotion, which
// is written as a negative glob so a backend nobody anticipated is
// treated as risky rather than inheriting ufw's safety.
func TestFirewall_UFWRulesAreSafeAndOthersAreNot(t *testing.T) {
	tests := []struct {
		name  string
		items []model.Item
		want  model.Reversibility
	}{
		{
			"a ufw rule",
			[]model.Item{ufwBackend(), ufwRule("1", "22/tcp ALLOW IN Anywhere")},
			model.ReversibilitySafe,
		},
		{
			"an nft rule",
			[]model.Item{
				item("fw:backend", "backend", "nft"),
				item("fw:nft:inet/filter:input:0", "table", "inet/filter", "chain", "input", "rule", "tcp dport 22 accept"),
			},
			model.ReversibilityRisky,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := facet(t, model.FacetFirewall, tt.items[0])
			after := facet(t, model.FacetFirewall, tt.items...)

			c := onlyChange(t, diffFacets(t, before, after))
			if c.Kind != model.KindFirewallRuleAdded {
				t.Fatalf("kind = %q, want %q", c.Kind, model.KindFirewallRuleAdded)
			}
			if c.Reversibility != tt.want {
				t.Errorf("reversibility = %v, want %v", c.Reversibility, tt.want)
			}
		})
	}
}

func policyItem(backend, table, chain, policy string) model.Item {
	return item("fw:policy:"+backend+":"+table+":"+chain,
		"table", table, "chain", chain, "policy", policy)
}

// TestFirewall_PolicyChange covers the change no rule item can carry:
// a chain's default policy decides every packet nothing matched, so
// INPUT going from drop to accept opens the box completely while every
// rule on it stays byte-identical.
func TestFirewall_PolicyChange(t *testing.T) {
	tests := []struct {
		name       string
		backend    string
		from, to   string
		wantChange bool
		wantSev    model.Severity
	}{
		{
			name: "nft drop to accept is critical", backend: "nft",
			from: "drop", to: "accept", wantChange: true, wantSev: model.SeverityCritical,
		},
		{
			name: "iptables accept to drop is high", backend: "iptables",
			from: "accept", to: "drop", wantChange: true, wantSev: model.SeverityHigh,
		},
		{
			name: "unchanged policy reports nothing", backend: "nft",
			from: "drop", to: "drop", wantChange: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := item("fw:backend", "backend", tt.backend)
			before := facet(t, model.FacetFirewall, b, policyItem(tt.backend, "filter", "INPUT", tt.from))
			after := facet(t, model.FacetFirewall, b, policyItem(tt.backend, "filter", "INPUT", tt.to))

			changes := diffFacets(t, before, after)
			if !tt.wantChange {
				if len(changes) != 0 {
					t.Fatalf("want no changes, got %v", kindsOf(changes))
				}
				return
			}

			c := onlyChange(t, changes)
			if c.Kind != model.KindFirewallPolicyChanged {
				t.Fatalf("kind = %q, want %q", c.Kind, model.KindFirewallPolicyChanged)
			}
			if c.Severity != tt.wantSev {
				t.Errorf("severity = %v, want %v", c.Severity, tt.wantSev)
			}
			if c.Before["policy"] != tt.from || c.After["policy"] != tt.to {
				t.Errorf("policy %q -> %q, want %q -> %q",
					c.Before["policy"], c.After["policy"], tt.from, tt.to)
			}
		})
	}
}

// TestFirewall_PolicyItemsAreNotRules keeps the policy family out of
// the positional machinery: a policy item must not be counted as a
// rule (which would hide a flush) and must not be paired by content.
func TestFirewall_PolicyItemsAreNotRules(t *testing.T) {
	pol := policyItem("iptables", "filter", "INPUT", "accept")
	before := facet(t, model.FacetFirewall, ufwBackend(), pol, ufwRule("1", "22/tcp ALLOW IN Anywhere"))
	after := facet(t, model.FacetFirewall, ufwBackend(), pol)

	c := onlyChange(t, diffFacets(t, before, after))
	if c.Kind != model.KindFirewallFlushed {
		t.Fatalf("kind = %q, want %q — a surviving policy item must not mask a flush", c.Kind, model.KindFirewallFlushed)
	}
}
