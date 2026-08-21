package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

var firewallTemplates = map[model.ChangeKind]template{
	model.KindFirewallRuleAdded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A new firewall rule was added: %s", c.Display),
			Detail:   fmt.Sprintf("%s: did not exist before, now active.", c.Display),
			Blast:    "Traffic matching this rule is now allowed or blocked according to what the rule says, where before it fell through to whatever came after it.",
			FixHint:  "ufw delete " + orUnknown(afterAttr(c, "rule")) + " (or the equivalent nft/iptables delete for a non-ufw backend).",
		}
	},

	model.KindFirewallRuleRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A firewall rule was removed: %s", c.Display),
			Detail:   fmt.Sprintf("%s: was active, no longer exists.", c.Display),
			Blast:    "Traffic that this rule used to allow or block now falls through to whatever rule comes after it — including, possibly, the chain's default policy.",
			FixHint:  "Re-add the rule with ufw (or the equivalent nft/iptables command for a non-ufw backend): " + orUnknown(beforeAttr(c, "rule")),
		}
	},

	model.KindFirewallRulesReordered: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The order of firewall rules changed in %s.", c.Display),
			Detail:   fmt.Sprintf("%s: the same rules are present, but they now run in a different order.", c.Display),
			Blast:    "A firewall matches the first rule that fits, so this can change what actually happens to traffic even though no rule's text changed.",
			FixHint:  "Re-sequence the chain by hand with nft or iptables to restore the previous rule order — there is no single command for this.",
		}
	},

	model.KindFirewallBackendChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: "The firewall switched from one backend to another.",
			Detail:   fmt.Sprintf("firewall backend: was %s, is now %s.", orUnknown(beforeAttr(c, "backend")), orUnknown(afterAttr(c, "backend"))),
			Blast:    "Every rule from the old backend is gone and every rule now in effect came from the new one — this is a wholesale replacement, not an edit.",
			FixHint:  fmt.Sprintf("Reinstall and reconfigure %s with its previous ruleset; rewind cannot switch a firewall backend back on its own.", orUnknown(beforeAttr(c, "backend"))),
		}
	},

	model.KindFirewallFlushed: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("Every rule in %s was removed at once.", c.Display),
			Detail:   fmt.Sprintf("%s: had %s rule(s), now has none.", c.Display, orUnknown(beforeAttr(c, "rule_count"))),
			Blast:    "Whatever those rules were blocking is now allowed through, subject only to the chain's default policy — this is the single widest-open change a firewall can make.",
			FixHint:  "Restore the previous rules by hand with ufw/nft/iptables, or reapply your firewall's saved configuration file.",
		}
	},

	model.KindFirewallRulesetChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("The %s ruleset changed in a way rewind could not parse into individual rules.", orUnknown(afterAttr(c, "backend"))),
			Detail:   fmt.Sprintf("%s: the raw ruleset text is different than before, but rewind can only say that, not what specifically moved.", c.Display),
			Blast:    "Something about what this firewall allows or blocks is different now; check it directly with your firewall's own status command.",
			FixHint:  "Compare the current ruleset against a known-good backup by hand — rewind did not store enough structure here to generate a precise fix.",
		}
	},

	model.KindFirewallPolicyChanged: func(c model.Change) Narrative {
		chain := fmt.Sprintf("%s %s", orUnknown(afterAttr(c, "table")), orUnknown(afterAttr(c, "chain")))
		return Narrative{
			Headline: fmt.Sprintf("The default rule for %s changed to %s.", chain, orUnknown(afterAttr(c, "policy"))),
			Detail:   fmt.Sprintf("%s: default policy moved from %s to %s.", chain, orUnknown(beforeAttr(c, "policy")), orUnknown(afterAttr(c, "policy"))),
			Blast:    "This decides what happens to any packet that no specific rule matches — moving it to accept can open this machine up wider than removing any single rule would.",
			FixHint:  fmt.Sprintf("iptables -P %s %s (or the nft equivalent) to restore the previous default.", chainNameOf(c.Subject), orUnknown(beforeAttr(c, "policy"))),
		}
	},
}

// chainNameOf pulls the chain segment out of a
// "fw:policy:<backend>:<table>:<chain>" subject key.
func chainNameOf(key model.ItemKey) string {
	s := string(key)
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return s[i+1:]
		}
	}
	return s
}
