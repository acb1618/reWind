package revert

import (
	"context"
	"fmt"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/diff"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
	"github.com/rewind-project/rewind/internal/snapshot"
)

// driftFinding is one change whose subject is no longer in the state
// the change left it in.
type driftFinding struct {
	ChangeID int
	Subject  model.ItemKey
	// Note is the plain-language explanation an operator reads.
	Note string
}

// collectLive runs every collector and returns what it saw.
//
// It uses the same collector set a snapshot uses, built the same way,
// so the drift check compares against exactly the observation a
// snapshot would have made. Collectors never write — that is their
// contract, not an assumption made here — which is what lets a dry run
// look at the machine without changing it.
func collectLive(ctx context.Context, env *runEnv) map[model.FacetKind]model.Facet {
	return collect.Run(ctx, snapshot.Collectors(env.cfg.Configs), collect.DefaultTimeout)
}

// checkDrift compares what the machine looks like now against the
// state each selected change left its subject in.
//
// This is rail 4, and the failure it prevents is specific: someone
// edited the file after the change was recorded, and a revert that went
// ahead would silently throw that newer edit away. rewind has no way to
// merge the two, so it stops and says which subject moved.
//
// Comparison goes through diff.SignificantlyChanged rather than
// comparing every attribute, so that an attribute describing how rewind
// observed something — a config item's storage flipping to metadata
// because a byte budget ran out — is not mistaken for the machine
// changing. Blocking a revert on that would be rewind refusing over a
// change it invented about itself.
func checkDrift(facets map[model.FacetKind]model.Facet, changes []model.Change) []driftFinding {
	var findings []driftFinding

	for _, c := range changes {
		facet, present := facets[c.Facet]
		live, found := findItem(facet, c.Subject)

		switch {
		case !present || facet.Status == model.FacetUnavailable:
			// Nothing was observed for this facet, so there is no
			// evidence either way. Absence of data is not evidence of
			// absence — the same rule the differ applies, applied here
			// so a collector that could not run does not turn into a
			// refusal.

		case c.After == nil:
			if found {
				findings = append(findings, driftFinding{
					ChangeID: c.ID, Subject: c.Subject,
					Note: fmt.Sprintf("%s is back on this machine, so something has already put it there since this change was recorded.",
						redact.SanitizeText(c.Display)),
				})
			}

		case !found:
			if facet.Status == model.FacetOK {
				findings = append(findings, driftFinding{
					ChangeID: c.ID, Subject: c.Subject,
					Note: fmt.Sprintf("%s is no longer on this machine, so something has already removed or replaced it since this change was recorded.",
						redact.SanitizeText(c.Display)),
				})
			}

		case diff.SignificantlyChanged(c.Subject, c.After, live.Attrs):
			findings = append(findings, driftFinding{
				ChangeID: c.ID, Subject: c.Subject,
				Note: fmt.Sprintf("%s is not what this change left it as, so something else has changed it since. Reverting now would throw that newer change away.",
					redact.SanitizeText(c.Display)),
			})
		}
	}
	return findings
}

func findItem(f model.Facet, key model.ItemKey) (model.Item, bool) {
	for _, it := range f.Items {
		if it.Key == key {
			return it, true
		}
	}
	return model.Item{}, false
}

// driftError turns findings into the single refusal an operator sees.
func driftError(findings []driftFinding) error {
	if len(findings) == 0 {
		return nil
	}
	notes := make([]string, 0, len(findings))
	for _, f := range findings {
		notes = append(notes, fmt.Sprintf("#%d %s", f.ChangeID, f.Note))
	}
	return fmt.Errorf("%w: %s Run this again with --force if you are certain you want the older version back",
		ErrDrift, joinLines(notes))
}
