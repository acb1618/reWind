package revert

import (
	"context"
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// PreRevertLabel is the label on the snapshot taken immediately before
// an apply. A revert is itself an event, and this is what makes it one
// rewind can undo.
const PreRevertLabel = "pre-revert"

// ChangeStatus is what became of one change in an apply.
type ChangeStatus uint8

const (
	// StatusApplied means the change was fully undone.
	StatusApplied ChangeStatus = iota
	// StatusRolledBack means the change failed partway and its own work
	// was put back. The machine is as it was before this change was
	// attempted.
	StatusRolledBack
	// StatusIncomplete means the change failed and rewind could not
	// fully put its own work back. This is the one status that needs a
	// human immediately, and it is reported as such.
	StatusIncomplete
	// StatusNotAttempted means an earlier change failed, so this one was
	// never started.
	StatusNotAttempted
	// StatusSkipped means the change was refused or unsupported, so
	// there was nothing to attempt.
	StatusSkipped
)

// String returns the lowercase form used in --json output.
func (s ChangeStatus) String() string {
	switch s {
	case StatusApplied:
		return "applied"
	case StatusRolledBack:
		return "rolled_back"
	case StatusIncomplete:
		return "incomplete"
	case StatusNotAttempted:
		return "not_attempted"
	case StatusSkipped:
		return "skipped"
	default:
		return fmt.Sprintf("status(%d)", uint8(s))
	}
}

// ChangeResult is what became of one selected change.
type ChangeResult struct {
	ID      int
	Kind    model.ChangeKind
	Display string
	Status  ChangeStatus
	// Err explains a failure, already sanitized.
	Err string
}

// Result is the precise account of an apply: what happened to every
// selected change, in order.
//
// It is populated whether or not the apply succeeded. Rail 8 requires
// that a partial failure reports exactly what applied, so the caller
// gets this alongside the error rather than instead of it.
type Result struct {
	// PreRevertSnapshot is the snapshot taken before anything changed.
	PreRevertSnapshot model.SnapshotID
	Changes           []ChangeResult
	// Pending is the open confirmation window, when one was armed.
	Pending *Pending
}

// Apply performs a plan.
//
// The order of what happens here is the order the rails are written in,
// and none of it is rearrangeable:
//
//  1. Establish that a lockout-guarded change could be undone
//     automatically, before anything is changed. A machine that cannot
//     arm the timer does not get the change at all.
//  2. Take the pre-revert snapshot. If that fails, stop: a revert we
//     cannot undo is not one to start.
//  3. Check that the machine still looks the way the changes left it.
//  4. Apply each change, one at a time, each fully or not at all.
//  5. Arm the confirmation window.
//
// It returns a Result in every case, including failure, because
// "exactly what applied" is the thing an operator needs most when
// something went wrong.
func Apply(ctx context.Context, opts Options, p *Plan) (*Result, error) {
	if p == nil {
		return nil, fmt.Errorf("revert: there is nothing to apply")
	}
	applicable := p.Applicable()
	res := &Result{Changes: initialResults(p)}
	if len(applicable) == 0 {
		return res, fmt.Errorf("revert: none of the selected changes is one rewind can undo for you")
	}

	env, err := opts.env()
	if err != nil {
		return res, err
	}

	// Rail 7, first half. Asking whether the timer *could* be armed
	// before touching anything is what stops a machine without systemd
	// from ending up with an sshd_config it cannot log in through and
	// nothing scheduled to undo it. There is no unguarded fallback.
	if p.Guarded {
		if err := checkTimerCanBeArmed(env.host); err != nil {
			return res, err
		}
	}

	// Rail 3. The snapshot is what makes this reversible in turn, so it
	// is taken before the first change and a failure to take it stops
	// the run. There is no option that skips it.
	if opts.Snapshotter == nil {
		return res, fmt.Errorf("revert: rewind was not given a way to record the machine's state first, so it has changed nothing")
	}
	preID, live, err := opts.Snapshotter.Take(ctx)
	if err != nil {
		return res, fmt.Errorf("revert: rewind could not record how the machine looks first, so it has changed nothing. A revert that cannot itself be undone is not one to start: %w", err)
	}
	res.PreRevertSnapshot = preID

	// Rail 4. The pre-revert snapshot is the freshest possible view of
	// the machine and it is already in hand, so the drift check reads
	// it rather than running every collector a second time.
	if !opts.Force {
		if err := driftError(checkDrift(live, changesOf(applicable))); err != nil {
			return res, err
		}
	}

	undo := &undoStack{}
	var pending *Pending
	if p.Guarded {
		pending, err = openConfirmWindow(env, p, applicable, undo)
		if err != nil {
			return res, err
		}
		res.Pending = pending
	}

	// Rails 8. Each change either fully applies or fully does not, and
	// the first failure ends the run — the changes after it are never
	// started, and the report says so rather than leaving an operator
	// to work out how far it got.
	applyErr := applyEach(ctx, env, applicable, undo, res)
	if applyErr != nil {
		if pending != nil {
			// Nothing is left applied that a confirmation could keep, so
			// the window has no purpose and its journal is stale.
			_ = removePending(env.host, env.pendingDir, pending.Token)
			res.Pending = nil
		}
		return res, applyErr
	}

	if pending != nil {
		pending.Undo = undo.list()
		if err := writePending(env.host, env.pendingDir, pending); err != nil {
			return res, rollBackAfterFailure(ctx, env, undo, res, err)
		}
		if err := armConfirmTimer(ctx, env.host, pending); err != nil {
			return res, rollBackAfterFailure(ctx, env, undo, res, err)
		}
	}
	return res, nil
}

// applyEach runs the applicable changes in order, stopping at the first
// failure.
func applyEach(ctx context.Context, env *runEnv, applicable []PlannedChange, undo *undoStack, res *Result) error {
	for i, pc := range applicable {
		undo.begin()
		err := pc.prepared.apply(ctx, env, undo)
		if err == nil {
			setStatus(res, pc.Change.ID, StatusApplied, "")
			continue
		}

		// This change failed. Put back only what this change did — the
		// earlier ones succeeded and stay applied, which is what the
		// report will say.
		//
		// The cause is wrapped rather than flattened into a string so
		// that a caller can still tell which rail stopped it. A revert
		// that failed on drift and one that failed on a broken
		// filesystem call for different reactions, and an operator who
		// only sees prose cannot script around either.
		status := StatusRolledBack
		outErr := fmt.Errorf("revert: change #%d could not be undone, so rewind stopped there: %w", pc.Change.ID, err)
		if undoErr := replayUndo(ctx, env, undo.current()); undoErr != nil {
			status = StatusIncomplete
			outErr = fmt.Errorf("%w — and putting it back did not fully succeed either: %v", outErr, undoErr)
		}
		undo.dropCurrent()
		setStatus(res, pc.Change.ID, status, redact.SanitizeText(outErr.Error()))

		for _, later := range applicable[i+1:] {
			setStatus(res, later.Change.ID, StatusNotAttempted, "")
		}
		return outErr
	}
	return nil
}

// rollBackAfterFailure undoes everything an apply did, for the case
// where the changes themselves succeeded but the safety machinery
// around them did not.
//
// Arming the confirmation timer is the case this exists for. If the
// changes are applied and the timer cannot be set, the machine is in
// exactly the state rail 7 forbids — changed, possibly unreachable, and
// with nothing scheduled to undo it. Putting it all back is the only
// answer.
func rollBackAfterFailure(ctx context.Context, env *runEnv, undo *undoStack, res *Result, cause error) error {
	if undoErr := replayUndo(ctx, env, undo.list()); undoErr != nil {
		markAll(res, StatusIncomplete)
		return fmt.Errorf("%w — and rewind could not put everything back afterwards: %v. Look at this machine now", cause, undoErr)
	}
	markAll(res, StatusRolledBack)
	res.Pending = nil
	return fmt.Errorf("%w — nothing was left changed", cause)
}

// openConfirmWindow prepares the confirmation window and writes its
// journal before the first change is made.
//
// Before, not after. If the process is killed halfway through applying,
// the journal is the only thing that knows how to put the machine back,
// and one written afterwards would be missing in exactly the case it
// exists for. Every later addition to the undo record rewrites it, so
// the file on disk is never more than one operation behind the machine.
func openConfirmWindow(env *runEnv, p *Plan, applicable []PlannedChange, undo *undoStack) (*Pending, error) {
	now := env.now()
	token, err := newToken(now)
	if err != nil {
		return nil, err
	}
	binary, err := resolveBinary()
	if err != nil {
		return nil, err
	}

	pending := &Pending{
		Token:     token,
		Unit:      confirmUnitPrefix + token,
		Binary:    binary,
		CreatedAt: now,
		Deadline:  now.Add(p.ConfirmWindow),
	}
	for _, pc := range applicable {
		pending.Changes = append(pending.Changes, PendingChange{
			ID: pc.Change.ID, Kind: string(pc.Change.Kind), Display: pc.Display,
		})
	}
	if err := writePending(env.host, env.pendingDir, pending); err != nil {
		return nil, err
	}

	undo.flush = func(ops []undoOp) error {
		p := *pending
		p.Undo = ops
		return writePending(env.host, env.pendingDir, &p)
	}
	return pending, nil
}

func initialResults(p *Plan) []ChangeResult {
	out := make([]ChangeResult, 0, len(p.Changes))
	for _, pc := range p.Changes {
		status := StatusSkipped
		if pc.Outcome == OutcomeApplicable {
			status = StatusNotAttempted
		}
		out = append(out, ChangeResult{
			ID: pc.Change.ID, Kind: pc.Change.Kind, Display: pc.Display,
			Status: status, Err: pc.Reason,
		})
	}
	return out
}

func setStatus(res *Result, id int, status ChangeStatus, message string) {
	for i := range res.Changes {
		if res.Changes[i].ID == id {
			res.Changes[i].Status = status
			res.Changes[i].Err = message
			return
		}
	}
}

func markAll(res *Result, status ChangeStatus) {
	for i := range res.Changes {
		if res.Changes[i].Status == StatusApplied {
			res.Changes[i].Status = status
		}
	}
}

func changesOf(planned []PlannedChange) []model.Change {
	out := make([]model.Change, 0, len(planned))
	for _, pc := range planned {
		out = append(out, pc.Change)
	}
	return out
}
