package diff

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// classification is one classifier's verdict about one item
// transition: which kind it is and how to name its subject to a human.
// The engine turns it into a model.Change by adding severity,
// reversibility, evidence and an id — none of which a classifier is
// allowed to decide.
type classification struct {
	kind    model.ChangeKind
	subject model.ItemKey
	display string
	before  model.Attrs
	after   model.Attrs
}

// classifier maps an item transition to at most one change kind. One
// per facet. Per the plan's decision, a classifier returns a single
// kind for a single item: an item that changed in several dimensions
// at once resolves through a documented precedence, so that reverting
// a change is unambiguously "restore this item".
type classifier interface {
	// facet identifies which facet this classifier handles.
	facet() model.FacetKind
	// classify returns the change for one transition, or false for no
	// change. before is nil on a creation, after is nil on a deletion;
	// they are never both nil.
	classify(before, after *model.Item) (classification, bool)
}

// pairer is an optional classifier capability: a facet whose ItemKeys
// encode a position rather than an identity supplies its own pairing,
// because keyed set difference on a positional key reports N changes
// for one inserted rule. Only the firewall and cron classifiers
// implement it, and .claude/rules/diff.md records why this escape
// hatch exists so it does not grow a third user by accident.
type pairer interface {
	pair(before, after []model.Item) []pairing
}

// collapser is an optional classifier capability: a facet-level event
// that would otherwise render as hundreds of item-level changes gets
// replaced by one aggregate. Switching a box from iptables to nft
// removes every iptables rule item and adds every nft one; reporting
// that faithfully is technically correct and operationally useless.
type collapser interface {
	collapse(before, after model.Facet, in []classification) []classification
}

// pairing is one before/after item pair to classify. Either side may
// be nil, never both.
type pairing struct {
	before *model.Item
	after  *model.Item
}

// classifiers is the registry, one per facet kind.
var classifiers = map[model.FacetKind]classifier{
	model.FacetPorts:    portsClassifier{},
	model.FacetServices: servicesClassifier{},
	model.FacetPackages: packagesClassifier{},
	model.FacetConfigs:  configsClassifier{},
	model.FacetFirewall: firewallClassifier{},
	model.FacetCron:     cronClassifier{},
	model.FacetIdentity: identityClassifier{},
}

// displayf builds a change's human-readable subject.
//
// Every rendered string goes through redact.SanitizeText, and that is a
// security control rather than formatting: a filename under a watched
// directory is attacker-chosen (ADR threat A6), and a firewall rule's
// text comes straight off the wire from `nft list ruleset`. Both end
// up in a terminal and in --json. Step 8 sanitizes again at render
// time; this is defence in depth, not redundancy.
func displayf(format string, args ...any) string {
	return redact.SanitizeText(fmt.Sprintf(format, args...))
}
