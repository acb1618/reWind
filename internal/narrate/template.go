// Package narrate turns a typed model.Change into plain language: what
// happened, exactly what changed, what it puts at risk, and how a
// human would undo it by hand.
//
// Voice rules (also recorded verbatim in .claude/rules/voice.md):
//
//   - Lead with consequence, not mechanism. Not "port 6379 bound to
//     0.0.0.0". Instead: "Your Redis database is now reachable from
//     the public internet. Anyone who finds it can read or delete
//     everything in it."
//   - Never use the words "facet", "snapshot delta", or any other
//     internal term.
//   - Never speculate about intent. We report what changed, not who
//     changed it or why.
//   - Assume the reader has never opened a systemd unit file.
//
// Every template in this package is exercised by a golden-file test in
// narrate_test.go; a reviewer judges the writing by reading those
// files directly, not by reading this code.
package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// Narrative is one change rendered into plain language.
type Narrative struct {
	// Headline is one sentence, no jargon, naming the real-world
	// consequence of the change.
	Headline string
	// Detail is exactly what changed, before → after.
	Detail string
	// Blast is one sentence on what this affects if left as-is.
	Blast string
	// FixHint is the exact command a human would run to undo the
	// change manually.
	FixHint string
}

// template renders one ChangeKind's Narrative from a Change. Templates
// never see anything about severity or reversibility: those are
// model.Resolve's job, and mixing them into wording would let two
// packages disagree about why something matters.
type template func(model.Change) Narrative

// templates is the registry: exactly one entry per model.ChangeKind.
// TestEveryKindHasATemplate enforces the bijection against model.Kinds,
// mirroring the completeness test internal/model already runs for the
// taxonomy itself.
var templates = mergeTemplates(
	portTemplates,
	serviceTemplates,
	packageTemplates,
	configTemplates,
	secretTemplates,
	firewallTemplates,
	cronTemplates,
	identityTemplates,
)

func mergeTemplates(maps ...map[model.ChangeKind]template) map[model.ChangeKind]template {
	out := make(map[model.ChangeKind]template)
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// Render turns one Change into its Narrative. It is the only exported
// entry point into this package.
//
// Every field is sanitized again here even though Change.Display was
// already sanitized when the diff engine built it: Change.Before and
// Change.After carry raw collector attributes that this package
// interpolates directly into sentences, and a filename or firewall
// rule under a watched path is attacker-chosen (ADR threat A6). This
// is defence in depth, not redundancy — see .claude/rules/diff.md,
// "Rendering".
func Render(c model.Change) (Narrative, error) {
	tmpl, ok := templates[c.Kind]
	if !ok {
		return Narrative{}, fmt.Errorf("narrate: no template registered for change kind %q", c.Kind)
	}
	n := tmpl(c)
	return Narrative{
		Headline: redact.SanitizeText(n.Headline),
		Detail:   redact.SanitizeText(n.Detail),
		Blast:    redact.SanitizeText(n.Blast),
		FixHint:  redact.SanitizeText(n.FixHint),
	}, nil
}

// --- small shared helpers, used across every per-facet template file ---

// beforeAttr and afterAttr read one attribute, tolerating a nil side
// (creation has no Before, deletion has no After).
func beforeAttr(c model.Change, key string) string {
	if c.Before == nil {
		return ""
	}
	return c.Before[key]
}

func afterAttr(c model.Change, key string) string {
	if c.After == nil {
		return ""
	}
	return c.After[key]
}

// orUnknown substitutes a plain-language placeholder for an empty
// value, so a template never renders an empty pair of quotes.
func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// orNone is orUnknown's counterpart for values whose natural empty
// state is "there wasn't one" rather than "we don't know" — a
// process holding a port, an owning group.
func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
