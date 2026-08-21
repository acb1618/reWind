package revert

import (
	"errors"
	"os"
)

// The conditions the revert engine refuses on. Each one corresponds to
// a safety rail in docs/adr/0002-revert-safety.md, and each is a
// sentinel so a caller — and a test — can assert which rail fired
// rather than matching on message text.
var (
	// ErrNoSelection is an apply or plan with no change ids. There is
	// no "revert everything": rail 2 means an empty selection is a
	// mistake, never an instruction to undo the lot.
	ErrNoSelection = errors.New("revert: no changes were selected")

	// ErrUnknownChange is a change id that is not in the diff.
	ErrUnknownChange = errors.New("revert: no change with that number")

	// ErrDrift is live state that no longer matches what the change
	// recorded. Rail 4.
	ErrDrift = errors.New("revert: the machine has changed since this was recorded")

	// ErrRefused is a change rewind will not undo. Rail 5 refuses by
	// kind; an executor returns this for the individual item it will
	// not touch whatever its kind says.
	ErrRefused = errors.New("revert: rewind will not undo this automatically")

	// ErrUnsupported is a change rewind could undo in principle but has
	// no way to perform in this version.
	ErrUnsupported = errors.New("revert: rewind cannot perform this undo yet")

	// ErrValidation is a proposed configuration that failed the
	// service's own syntax check. Rail 6.
	ErrValidation = errors.New("revert: the restored configuration is not valid")

	// ErrNoValidator is a configured validator whose program is not
	// installed. It aborts the change rather than degrading to no
	// check at all. Rail 6.
	ErrNoValidator = errors.New("revert: the checker for this file is not installed")

	// ErrNoConfirmTimer is a lockout-guarded change on a machine where
	// the confirmation timer cannot be armed. Rail 7.
	ErrNoConfirmTimer = errors.New("revert: the confirmation timer cannot be set up on this machine")

	// ErrUnsafePath is a write target that is not a plain absolute
	// path, or is reached through a symbolic link.
	ErrUnsafePath = errors.New("revert: unsafe path")

	// ErrOutsideDomain is a write target outside the set of files the
	// executor is permitted to touch.
	ErrOutsideDomain = errors.New("revert: path is outside what rewind may write")

	// ErrRedacted is content rewind withheld a secret from and
	// therefore cannot write back faithfully.
	ErrRedacted = errors.New("revert: a secret was removed from this, so it cannot be restored exactly")

	// ErrNoPending is a confirm or rollback with no pending window.
	ErrNoPending = errors.New("revert: nothing is waiting to be confirmed")
)

// unwrapPathErr digs an *os.PathError out of a wrapped error so
// os.IsNotExist can answer about it.
func unwrapPathErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe
	}
	return err
}
