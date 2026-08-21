package collect

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// FirewallCollector collects the active firewall ruleset, preferring
// nft, then iptables/ip6tables, then ufw — whichever backend is
// present on PATH, in that order. It normalises rules into a rule
// list where the backend's format allows it, and always keeps the
// raw command output as a fallback blob so nothing is lost when
// normalisation can't make sense of a line.
type FirewallCollector struct {
	exec     execFunc
	lookPath lookPathFunc
}

// NewFirewallCollector returns a FirewallCollector that shells out to
// the real nft, iptables-save, ip6tables-save, and ufw binaries.
func NewFirewallCollector() *FirewallCollector {
	return &FirewallCollector{exec: realExec, lookPath: exec.LookPath}
}

// Kind identifies this collector's facet as firewall.
func (c *FirewallCollector) Kind() model.FacetKind { return model.FacetFirewall }

// Available reports whether any supported firewall backend is on
// PATH.
func (c *FirewallCollector) Available() bool {
	for _, bin := range []string{"nft", "iptables-save", "ufw"} {
		if _, err := c.lookPath(bin); err == nil {
			return true
		}
	}
	return false
}

// Collect gathers the ruleset from the first available backend, in
// nft / iptables / ufw preference order, into one firewall facet.
func (c *FirewallCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()

	if _, err := c.lookPath("nft"); err == nil {
		return c.collectNft(ctx, started)
	}
	if _, err := c.lookPath("iptables-save"); err == nil {
		return c.collectIptables(ctx, started)
	}
	if _, err := c.lookPath("ufw"); err == nil {
		return c.collectUfw(ctx, started)
	}

	return buildFacet(model.FacetFirewall, nil, []string{"no supported firewall backend found"}, started), nil
}

func (c *FirewallCollector) collectNft(ctx context.Context, started time.Time) (model.Facet, error) {
	var errs []string
	out, err := c.exec(ctx, "nft", "list", "ruleset")
	if err != nil {
		errs = append(errs, fmt.Sprintf("nft list ruleset: %v", err))
		return buildFacet(model.FacetFirewall, backendItem("nft"), errs, started), nil
	}

	parsed := parseNftRuleset(out)
	items := backendItem("nft")
	items = append(items, parsed...)
	items = appendRawFallback(items, "nft", out, countRuleItems(parsed))
	return buildFacet(model.FacetFirewall, items, errs, started), nil
}

func (c *FirewallCollector) collectIptables(ctx context.Context, started time.Time) (model.Facet, error) {
	var errs []string
	items := backendItem("iptables")

	v4, err := c.exec(ctx, "iptables-save")
	if err != nil {
		errs = append(errs, fmt.Sprintf("iptables-save: %v", err))
	} else {
		items = append(items, parseIptablesSave("iptables", v4)...)
	}

	var v6 []byte
	if _, lerr := c.lookPath("ip6tables-save"); lerr == nil {
		v6, err = c.exec(ctx, "ip6tables-save")
		if err != nil {
			errs = append(errs, fmt.Sprintf("ip6tables-save: %v", err))
		} else {
			items = append(items, parseIptablesSave("ip6tables", v6)...)
		}
	}

	items = appendRawFallback(items, "iptables", append(append([]byte{}, v4...), v6...), countRuleItems(items))
	return buildFacet(model.FacetFirewall, items, errs, started), nil
}

func (c *FirewallCollector) collectUfw(ctx context.Context, started time.Time) (model.Facet, error) {
	var errs []string
	out, err := c.exec(ctx, "ufw", "status", "numbered")
	if err != nil {
		errs = append(errs, fmt.Sprintf("ufw status numbered: %v", err))
		return buildFacet(model.FacetFirewall, backendItem("ufw"), errs, started), nil
	}

	rules := parseUfwStatus(out)
	items := backendItem("ufw")
	items = append(items, rules...)
	items = appendRawFallback(items, "ufw", out, countRuleItems(rules))
	return buildFacet(model.FacetFirewall, items, errs, started), nil
}

// backendItem records which backend produced this facet, so the diff
// engine can raise a dedicated firewall.backend_changed change.
func backendItem(backend string) []model.Item {
	return []model.Item{{
		Key:   "fw:backend",
		Attrs: model.Attrs{"backend": backend},
	}}
}

// policyItemPrefix names the chain-policy item family. A chain's
// default policy is what happens to a packet no rule matched, so
// flipping INPUT from drop to accept opens the box completely without
// touching a single rule. It is keyed by identity rather than by
// position, unlike the rule items around it.
const policyItemPrefix = "fw:policy:"

// policyItem records one chain's default policy.
//
// The value is lowercased because iptables spells it ACCEPT and nft
// spells it accept, and the severity table matches one exact value per
// escalator — see .claude/rules/diff.md. Normalising here keeps the
// conditional out of the taxonomy.
func policyItem(backend, table, chain, policy string) model.Item {
	return model.Item{
		Key: model.ItemKey(fmt.Sprintf("%s%s:%s:%s", policyItemPrefix, backend, table, chain)),
		Attrs: model.Attrs{
			"table":  table,
			"chain":  chain,
			"policy": strings.ToLower(policy),
		},
	}
}

// countRuleItems counts the rule items in a slice, excluding the
// backend marker, the raw fallback blob, and the chain-policy items.
// Only rules decide whether normalisation found anything, so only
// rules may suppress the raw fallback.
func countRuleItems(items []model.Item) int {
	n := 0
	for _, it := range items {
		s := string(it.Key)
		if s == "fw:backend" || strings.HasPrefix(s, "fw:raw:") || strings.HasPrefix(s, policyItemPrefix) {
			continue
		}
		n++
	}
	return n
}

// appendRawFallback adds a single raw-text blob item when
// normalisation found no rules to parse out of non-empty output, so
// that diffing still has something to compare against instead of
// silently reporting zero rules.
func appendRawFallback(items []model.Item, backend string, raw []byte, ruleCount int) []model.Item {
	if ruleCount > 0 || len(bytes.TrimSpace(raw)) == 0 {
		return items
	}
	return append(items, model.Item{
		Key:   model.ItemKey(fmt.Sprintf("fw:raw:%s", backend)),
		Attrs: model.Attrs{"backend": backend, "raw": string(raw)},
	})
}

// nftBlockRE matches nft's "table <family> <name> {" and
// "chain <name> {" block openers.
var (
	nftTableRE = regexp.MustCompile(`^table\s+(\S+)\s+(\S+)\s*\{`)
	nftChainRE = regexp.MustCompile(`^chain\s+(\S+)\s*\{`)
	// nftPolicyRE pulls the default policy out of a base chain's
	// "type filter hook input priority 0; policy drop;" header.
	nftPolicyRE = regexp.MustCompile(`\bpolicy\s+([A-Za-z]+)\s*;`)
)

// parseNftRuleset walks `nft list ruleset` output, tracking the
// current table/chain via brace nesting, and emits one item per rule
// line (skipping block openers and closers) plus one policy item per
// base chain, taken from the type/hook/policy header.
func parseNftRuleset(out []byte) []model.Item {
	var items []model.Item
	var table, chain string
	var idx int

	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		switch {
		case nftTableRE.MatchString(line):
			m := nftTableRE.FindStringSubmatch(line)
			table = fmt.Sprintf("%s/%s", m[1], m[2])
			chain, idx = "", 0
			continue
		case nftChainRE.MatchString(line):
			chain = nftChainRE.FindStringSubmatch(line)[1]
			idx = 0
			continue
		case line == "}":
			continue
		case strings.HasPrefix(line, "type ") && strings.Contains(line, "policy"):
			// A base chain's header, not a rule — but the default
			// policy it carries decides what happens to every packet
			// no rule matches, so it becomes its own item.
			if m := nftPolicyRE.FindStringSubmatch(line); m != nil && table != "" && chain != "" {
				items = append(items, policyItem("nft", table, chain, m[1]))
			}
			continue
		}
		if table == "" || chain == "" {
			continue
		}
		items = append(items, model.Item{
			Key: model.ItemKey(fmt.Sprintf("fw:nft:%s:%s:%d", table, chain, idx)),
			Attrs: model.Attrs{
				"table": table,
				"chain": chain,
				"rule":  line,
			},
		})
		idx++
	}
	return items
}

// parseIptablesSave walks iptables-save/ip6tables-save output,
// tracking the current table via "*<table>" lines, and emits one item
// per "-A ..." append rule plus one policy item per ":<chain> <policy>"
// declaration that carries a real policy.
func parseIptablesSave(family string, out []byte) []model.Item {
	var items []model.Item
	var table string
	var idx int

	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "", strings.HasPrefix(line, "#"), line == "COMMIT":
			continue
		case strings.HasPrefix(line, "*"):
			table = strings.TrimPrefix(line, "*")
			idx = 0
			continue
		case strings.HasPrefix(line, ":"):
			// ":INPUT DROP [0:0]" — a chain declaration carrying its
			// default policy. Built-in chains have one; a user-defined
			// chain has "-" instead, and no policy item.
			fields := strings.Fields(strings.TrimPrefix(line, ":"))
			if len(fields) >= 2 && fields[1] != "-" {
				items = append(items, policyItem(family, table, fields[0], fields[1]))
			}
			continue
		case strings.HasPrefix(line, "-A "):
			fields := strings.Fields(line)
			chain := ""
			if len(fields) > 1 {
				chain = fields[1]
			}
			items = append(items, model.Item{
				Key: model.ItemKey(fmt.Sprintf("fw:%s:%s:%s:%d", family, table, chain, idx)),
				Attrs: model.Attrs{
					"table": table,
					"chain": chain,
					"rule":  line,
				},
			})
			idx++
		}
	}
	return items
}

// ufwNumberedRE matches one numbered rule line from
// `ufw status numbered`, e.g. "[ 1] 22/tcp   ALLOW IN   Anywhere".
var ufwNumberedRE = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+)$`)

// parseUfwStatus walks `ufw status numbered` output and emits one
// item per numbered rule line.
func parseUfwStatus(out []byte) []model.Item {
	var items []model.Item
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		m := ufwNumberedRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		number, rule := m[1], strings.Join(strings.Fields(m[2]), " ")
		items = append(items, model.Item{
			Key:   model.ItemKey(fmt.Sprintf("fw:ufw:%s", number)),
			Attrs: model.Attrs{"rule": rule},
		})
	}
	return items
}
