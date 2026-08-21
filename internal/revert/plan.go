package revert

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/narrate"
	"github.com/rewind-project/rewind/internal/redact"
)

// Prepare works out what reverting the selected changes would involve,
// and changes nothing while it does so.
//
// This is rail 1, and it is a property of the shape of the code rather
// than a flag: every effect on the machine goes through Host, and Plan
// only ever calls its reading methods. There is no code path from here
// to a write, so there is nothing for a future refactor to accidentally
// switch on.
func Prepare(ctx context.Context, opts Options) (*Plan, error) {
	selected, err := selectChanges(opts)
	if err != nil {
		return nil, err
	}
	env, err := opts.env()
	if err != nil {
		return nil, err
	}

	p := &Plan{From: opts.From, To: opts.To, ConfirmWindow: opts.confirmWindow()}
	for _, c := range selected {
		pc := planOne(ctx, env, c)
		if pc.err != nil {
			return nil, pc.err
		}
		p.Changes = append(p.Changes, pc.planned)
		if pc.planned.Guarded && pc.planned.Outcome == OutcomeApplicable {
			p.Guarded = true
		}
	}

	if opts.PreviewDrift && !opts.Force {
		for _, f := range checkDrift(collectLive(ctx, env), changesOf(p.Applicable())) {
			p.Drift = append(p.Drift, DriftNote{ChangeID: f.ChangeID, Note: f.Note})
		}
	}
	return p, nil
}

// selectChanges resolves the requested ids against the diff.
//
// An empty selection is an error, never "all of them". That is rail 2,
// and it is enforced here rather than at the command line so that no
// future caller of this package can reach a whole-machine revert by
// passing an empty slice — there is no value of Select that means
// everything.
func selectChanges(opts Options) ([]model.Change, error) {
	if len(opts.Select) == 0 {
		return nil, fmt.Errorf("%w: name the changes to undo by their numbers, for example --change 3,7. There is no flag that reverts everything", ErrNoSelection)
	}

	byID := make(map[int]model.Change, len(opts.Changes))
	for _, c := range opts.Changes {
		byID[c.ID] = c
	}

	seen := map[int]struct{}{}
	ids := append([]int(nil), opts.Select...)
	sort.Ints(ids)

	out := make([]model.Change, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		c, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("%w: there is no change #%d in this comparison", ErrUnknownChange, id)
		}
		out = append(out, c)
	}
	return out, nil
}

// plannedOrError carries either a planned change or a failure that
// should stop the whole plan.
type plannedOrError struct {
	planned PlannedChange
	err     error
}

// planOne decides what would happen to one change.
func planOne(ctx context.Context, env *runEnv, c model.Change) plannedOrError {
	pc := PlannedChange{
		Change:  c,
		Display: redact.SanitizeText(c.Display),
		Guarded: isGuarded(c),
		Manual:  manualInstruction(c),
	}

	// Rail 5, first and unconditionally. Severity and reversibility are
	// re-derived from the kind table rather than read off the change,
	// because a Change is data and this package treats data from the
	// store as untrusted — a record claiming a package downgrade is
	// "safe" must not be believed just because it says so.
	_, reversibility, err := model.Resolve(c.Kind, c.Subject, effectiveAttrs(c))
	if err != nil {
		return plannedOrError{err: fmt.Errorf("revert: change #%d: %w", c.ID, err)}
	}
	if reversibility == model.ReversibilityRefused {
		pc.Outcome = OutcomeRefused
		pc.Reason = refusalReason(c)
		return plannedOrError{planned: pc}
	}

	e, ok := executorFor(c.Kind)
	if !ok {
		reason, listed := unsupportedReason(c.Kind)
		if !listed {
			// Neither refused, nor executable, nor declared as a gap.
			// TestRail5_EveryKindIsPlannable fails the build on this,
			// so reaching it at runtime means the taxonomy grew without
			// the test running. Refusing is the fail-safe answer.
			pc.Outcome = OutcomeUnsupported
			pc.Reason = "rewind has no way to undo this kind of change and no note explaining why. Treat that as a bug, and make the change by hand."
			return plannedOrError{planned: pc}
		}
		pc.Outcome = OutcomeUnsupported
		pc.Reason = reason
		return plannedOrError{planned: pc}
	}

	prep, err := e.prepare(ctx, env, c)
	if err != nil {
		outcome, ok := outcomeForPrepareError(err)
		if !ok {
			return plannedOrError{err: fmt.Errorf("revert: change #%d: %w", c.ID, err)}
		}
		pc.Outcome = outcome
		pc.Reason = redact.SanitizeText(err.Error())
		return plannedOrError{planned: pc}
	}
	if prep == nil || prep.apply == nil {
		return plannedOrError{err: fmt.Errorf("revert: change #%d: rewind described work it does not know how to perform", c.ID)}
	}

	pc.Outcome = OutcomeApplicable
	pc.Steps = prep.steps
	pc.Validator = prep.validator
	pc.prepared = prep
	return plannedOrError{planned: pc}
}

// outcomeForPrepareError decides whether an executor's refusal is one
// this change reports and moves past, or one that stops the plan.
//
// A refusal about this particular item — its content was redacted, its
// path is unsafe, its checker is missing — belongs on the change, so a
// dry run can show a mixed list of what would and would not happen.
// Anything else is a failure of rewind or of the store, and quietly
// turning it into "cannot do that one" would hide a broken store behind
// a per-change note.
func outcomeForPrepareError(err error) (Outcome, bool) {
	switch {
	case errors.Is(err, ErrUnsupported):
		return OutcomeUnsupported, true
	case errors.Is(err, ErrRefused),
		errors.Is(err, ErrRedacted),
		errors.Is(err, ErrUnsafePath),
		errors.Is(err, ErrOutsideDomain),
		errors.Is(err, ErrNoValidator):
		return OutcomeRefused, true
	}
	return 0, false
}

func effectiveAttrs(c model.Change) model.Attrs {
	if c.After != nil {
		return c.After
	}
	return c.Before
}

// manualInstruction is the command a human would run themselves, taken
// from the same narration `rewind diff` printed.
//
// Reusing it rather than writing a second set of instructions here is
// what keeps the two surfaces from disagreeing: an operator who read
// the fix in the diff and then runs revert sees the same sentence, not
// a paraphrase of it.
func manualInstruction(c model.Change) string {
	n, err := narrate.Render(c)
	if err != nil {
		return ""
	}
	return n.FixHint
}

// refusalReason explains, in the operator's terms, why rewind will not
// undo a change automatically.
//
// It leads with the consequence of doing it wrong rather than with the
// word "refused", because "rewind will not do this" is only useful next
// to "and here is what would go wrong if it did".
func refusalReason(c model.Change) string {
	switch c.Facet {
	case model.FacetPorts:
		return "A port is not a setting, it is a program holding a socket. There is no such thing as closing one — you stop or reconfigure the program behind it, and rewind will not guess which of those you meant."
	case model.FacetPackages:
		return "Putting a package back to an earlier version means downloading it again and can pull other packages with it. rewind never reaches the network on your behalf, and a downgrade that half-succeeds is worse than one that never started."
	}
	switch c.Kind {
	case model.KindSecretKeyAdded, model.KindSecretKeyRemoved, model.KindSecretValueChanged:
		return "rewind recorded that this secret changed, and deliberately never recorded the value. There is nothing to put back — which is the point."
	case model.KindIdentityUserRemoved, model.KindIdentityUserAdded, model.KindIdentitySystemUserAdded,
		model.KindIdentityUIDChanged, model.KindIdentityGIDChanged, model.KindIdentityHomeChanged,
		model.KindIdentityShellChanged, model.KindIdentityLoginEnabled, model.KindIdentityLoginDisabled:
		return "This is an edit to the account files. Getting one wrong can orphan every file a user owns and lock people out of the machine, so rewind never writes them."
	case model.KindIdentityGroupAdded, model.KindIdentityGroupRemoved,
		model.KindIdentityGroupMembersChanged, model.KindIdentityGroupGIDChanged:
		return "This is an edit to the group files. Getting one wrong can lock people out of the machine, so rewind never writes them."
	case model.KindIdentitySSHKeyRemoved:
		return "rewind records an SSH key as a fingerprint and throws the key itself away, so the key that would have to be written back does not exist anywhere in its records. Ask whoever owns the key for it again."
	case model.KindFirewallFlushed, model.KindFirewallBackendChanged, model.KindFirewallRulesetChanged:
		return "Every firewall rule on this machine changed at once. rewind can tell you that it happened, but rebuilding a whole rule set from a description of it is exactly where a mistake leaves the machine open."
	case model.KindConfigTypeChanged, model.KindConfigSymlinkTargetChange:
		return "This path is no longer the kind of file it was. Restoring content over a symbolic link would write through it to somewhere else entirely, so rewind stops here."
	case model.KindServiceRemoved:
		return "A service that is gone was removed by whatever installed it. Putting it back is a package operation, not a service one."
	case model.KindServiceUnitChanged:
		return "The unit file behind this service changed. Undo it as a change to that file, where rewind can check the result before anything restarts."
	}
	return "rewind does not undo this kind of change automatically, because getting it wrong is worse than leaving it in place."
}
