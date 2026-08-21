package diff

import (
	"sort"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// firewallClassifier handles the backend marker, the parsed rule list,
// and the raw fallback blob.
//
// It is the only classifier that implements both optional
// capabilities, and it needs both for the same underlying reason: a
// firewall's items are positional and its most important events are
// facet-wide rather than per-item.
type firewallClassifier struct{}

func (firewallClassifier) facet() model.FacetKind { return model.FacetFirewall }

func (firewallClassifier) pair(before, after []model.Item) []pairing {
	// No residual pairing: a firewall rule's text is its identity, so
	// an "edited" rule is a different rule. Pairing the two would let
	// a changed filter through as a no-op.
	return pairPositional(before, after, isFirewallRule, firewallContentKey, false)
}

// firewallPolicyPrefix names the chain-policy items, which are keyed
// by identity (backend, table, chain) rather than by position and so
// pair by key like any ordinary item.
const firewallPolicyPrefix = "fw:policy:"

// isFirewallRule reports whether a key is one of the index-keyed rule
// families, as opposed to "fw:backend", "fw:raw:<backend>", or
// "fw:policy:<backend>:<table>:<chain>".
func isFirewallRule(key model.ItemKey) bool {
	s := string(key)
	return strings.HasPrefix(s, "fw:") &&
		s != "fw:backend" &&
		!strings.HasPrefix(s, "fw:raw:") &&
		!strings.HasPrefix(s, firewallPolicyPrefix)
}

// firewallContentKey identifies a rule by chain and text. The bucket
// includes table and chain so a rule moving between chains reads as a
// removal plus an addition, which is what it is.
func firewallContentKey(it model.Item) string {
	a := it.Attrs
	return strings.Join([]string{ruleBackend(it.Key), a["table"], a["chain"], a["rule"]}, "\x00")
}

// ruleBackend extracts the backend segment of a rule key
// ("fw:nft:...", "fw:iptables:...", "fw:ufw:1").
func ruleBackend(key model.ItemKey) string {
	s := trimPrefix(string(key), "fw:")
	if i := strings.Index(s, ":"); i >= 0 {
		return s[:i]
	}
	return s
}

func (firewallClassifier) classify(before, after *model.Item) (classification, bool) {
	key := keyOf(before, after)

	switch {
	case key == "fw:backend":
		if before == nil || after == nil {
			// The backend marker appearing or disappearing means the
			// facet went from uncollected to collected or back, which
			// the facet status already reports. Nothing to add.
			return classification{}, false
		}
		if !changed(key, before.Attrs, after.Attrs, "backend") {
			return classification{}, false
		}
		return classification{
			kind:    model.KindFirewallBackendChanged,
			subject: key,
			display: displayf("firewall backend %s to %s", before.Attrs["backend"], after.Attrs["backend"]),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true

	case strings.HasPrefix(string(key), firewallPolicyPrefix):
		// One-sided means the chain, table, or backend itself came or
		// went, which the rule changes and the backend marker already
		// report; a policy with nothing to compare against is not
		// evidence that anyone changed one.
		if before == nil || after == nil || !changed(key, before.Attrs, after.Attrs, "policy") {
			return classification{}, false
		}
		return classification{
			kind:    model.KindFirewallPolicyChanged,
			subject: key,
			display: firewallPolicyDisplay(after, before.Attrs["policy"]),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true

	case strings.HasPrefix(string(key), "fw:raw:"):
		// The low-fidelity path the ADR sanctions: we could not parse
		// this backend's output into rules, so all we can honestly say
		// is that the ruleset text is not what it was.
		if before == nil || after == nil || !changed(key, before.Attrs, after.Attrs, "raw") {
			return classification{}, false
		}
		return classification{
			kind:    model.KindFirewallRulesetChanged,
			subject: key,
			display: displayf("the %s ruleset", after.Attrs["backend"]),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true
	}

	switch {
	case before == nil:
		return classification{
			kind:    model.KindFirewallRuleAdded,
			subject: after.Key,
			display: firewallRuleDisplay(after),
			after:   after.Attrs,
		}, true
	case after == nil:
		return classification{
			kind:    model.KindFirewallRuleRemoved,
			subject: before.Key,
			display: firewallRuleDisplay(before),
			before:  before.Attrs,
		}, true
	default:
		// Content pairing matched these two, so the rule text is
		// identical and at most the index moved. Whether that matters
		// is not decidable from one item: inserting a rule at the top
		// shifts every index below it without changing the relative
		// order of anything, while genuinely moving one rule past
		// another changes what the box does. Only the whole chain
		// knows which happened, so collapse decides.
		return classification{}, false
	}
}

// collapse replaces rule churn with the facet-level event that caused
// it, when there is one.
//
// Two cases, both of which would otherwise bury the operator:
// switching backend removes every rule of the old backend and adds
// every rule of the new one, and flushing removes all of them at once.
// Reporting either faithfully as hundreds of rows is technically
// accurate and operationally useless.
func (firewallClassifier) collapse(before, after model.Facet, in []classification) []classification {
	var backendChange *classification
	var ruleChanges, other []classification
	for i := range in {
		switch in[i].kind {
		case model.KindFirewallBackendChanged:
			backendChange = &in[i]
		case model.KindFirewallRuleAdded, model.KindFirewallRuleRemoved, model.KindFirewallRulesReordered:
			ruleChanges = append(ruleChanges, in[i])
		default:
			other = append(other, in[i])
		}
	}

	if backendChange != nil {
		// Every rule item belongs to whichever backend produced it, so
		// after a switch none of them is comparable to any other. The
		// backend change is the whole story.
		out := append([]classification{*backendChange}, other...)
		return out
	}

	// Reordering is a property of a chain's sequence, not of any one
	// rule, so it is computed here rather than per item. A firewall
	// matches first rule wins: moving an allow above a deny changes
	// what the box does even though every rule's text is untouched,
	// and reporting nothing there would be a real miss.
	ruleChanges = append(ruleChanges, reorderings(before, after)...)

	beforeRules, afterRules := countRules(before), countRules(after)
	// A firewall that had rules and now has none, with the backend
	// unchanged and both sides fully collected. This covers a genuine
	// flush and also `ufw disable`, which reports no numbered rules —
	// the two are indistinguishable from the collector's output, and
	// conflating them under one CRITICAL kind is more honest than
	// inventing a distinction we cannot observe.
	if beforeRules > 0 && afterRules == 0 &&
		before.Status == model.FacetOK && after.Status == model.FacetOK {
		flushed := classification{
			kind:    model.KindFirewallFlushed,
			subject: "fw:backend",
			display: displayf("the %s firewall", backendOf(after)),
			before:  model.Attrs{"rule_count": itoa(beforeRules)},
			after:   model.Attrs{"rule_count": "0"},
		}
		return append([]classification{flushed}, other...)
	}

	return append(ruleChanges, other...)
}

// reorderings reports one change per chain whose surviving rules
// changed their relative order.
func reorderings(before, after model.Facet) []classification {
	beforeByBucket := rulesByBucket(before)
	afterByBucket := rulesByBucket(after)

	buckets := make([]string, 0, len(afterByBucket))
	for b := range afterByBucket {
		if _, ok := beforeByBucket[b]; ok {
			buckets = append(buckets, b)
		}
	}
	sort.Strings(buckets)

	var out []classification
	for _, b := range buckets {
		bRules, aRules := beforeByBucket[b], afterByBucket[b]
		if !sequenceMoved(texts(bRules), texts(aRules)) {
			continue
		}
		// Subject is the chain's first surviving rule: a real ItemKey,
		// and stable because items arrive sorted.
		anchor := aRules[0]
		out = append(out, classification{
			kind:    model.KindFirewallRulesReordered,
			subject: anchor.Key,
			display: reorderDisplay(anchor),
			before:  anchor.Attrs,
			after:   anchor.Attrs,
		})
	}
	return out
}

// rulesByBucket groups a facet's rule items by backend, table and
// chain, preserving their sorted (that is, positional) order.
func rulesByBucket(f model.Facet) map[string][]model.Item {
	out := map[string][]model.Item{}
	for _, it := range f.Items {
		if !isFirewallRule(it.Key) {
			continue
		}
		b := strings.Join([]string{ruleBackend(it.Key), it.Attrs["table"], it.Attrs["chain"]}, "\x00")
		out[b] = append(out[b], it)
	}
	return out
}

func texts(items []model.Item) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Attrs["rule"])
	}
	return out
}

// sequenceMoved reports whether the rules common to both sides appear
// in a different relative order. Rules added or removed are excluded
// first, so an insertion — which shifts every index below it without
// moving anything past anything else — reports nothing.
func sequenceMoved(before, after []string) bool {
	b := retainCommon(before, after)
	a := retainCommon(after, before)
	if len(b) != len(a) {
		return false
	}
	for i := range b {
		if b[i] != a[i] {
			return true
		}
	}
	return false
}

// retainCommon returns src with entries that have no counterpart in
// other removed, respecting multiplicity so duplicate rules behave.
func retainCommon(src, other []string) []string {
	remaining := make(map[string]int, len(other))
	for _, s := range other {
		remaining[s]++
	}
	out := make([]string, 0, len(src))
	for _, s := range src {
		if remaining[s] > 0 {
			remaining[s]--
			out = append(out, s)
		}
	}
	return out
}

func countRules(f model.Facet) int {
	n := 0
	for _, it := range f.Items {
		if isFirewallRule(it.Key) {
			n++
		}
	}
	return n
}

func backendOf(f model.Facet) string {
	for _, it := range f.Items {
		if it.Key == "fw:backend" {
			return it.Attrs["backend"]
		}
	}
	return "unknown"
}

// reorderDisplay names the chain whose order changed. ufw rules carry
// no table or chain, so they are named by their backend instead.
func reorderDisplay(anchor model.Item) string {
	if anchor.Attrs["chain"] != "" {
		return displayf("%s %s", anchor.Attrs["table"], anchor.Attrs["chain"])
	}
	return displayf("the %s rule order", ruleBackend(anchor.Key))
}

// firewallPolicyDisplay names the chain whose default policy moved,
// and both ends of the move: "the policy changed" without saying to
// what is the difference between a line an operator can act on and one
// they have to go and check.
func firewallPolicyDisplay(after *model.Item, from string) string {
	return displayf("%s %s default policy %s to %s",
		after.Attrs["table"], after.Attrs["chain"], from, after.Attrs["policy"])
}

func firewallRuleDisplay(it *model.Item) string {
	a := it.Attrs
	if a["chain"] != "" {
		return displayf("%s %s: %s", a["table"], a["chain"], a["rule"])
	}
	return displayf("%s", a["rule"])
}
