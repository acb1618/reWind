package revert

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/redact"
)

// DefaultPendingDir is where rollback journals live.
//
// It sits beside the store rather than inside it, and not in /run or
// /tmp, for three reasons that each rule out an alternative. It must
// survive a reboot, because rebooting is the first thing a locked-out
// operator does — which rules out /run, a tmpfs that would erase the
// rollback material at exactly the moment it is needed. It must be
// readable only by root, because it holds the previous contents of
// sshd_config and authorized_keys — which rules out /tmp. And it is
// not snapshot data, so it does not belong in git.
//
// This is a deliberate widening of the rule that only internal/store
// writes under /var/lib/rewind; docs/adr/0002-revert-safety.md records
// it and says why.
const DefaultPendingDir = "/var/lib/rewind/pending"

// pendingDirMode and pendingFileMode keep a journal as private as the
// store it sits beside. A journal holds the previous contents of the
// files that decide who can log in.
const (
	pendingDirMode  os.FileMode = 0o700
	pendingFileMode os.FileMode = 0o600
)

// PendingChange identifies one change inside a confirmation window, for
// the report an operator reads when they ask what is waiting.
type PendingChange struct {
	ID      int    `json:"id"`
	Kind    string `json:"kind"`
	Display string `json:"display"`
}

// Pending is one applied-but-unconfirmed set of changes, together with
// everything needed to undo it from a different process.
//
// Everything here is data. Nothing in a journal is a reference to
// something only the process that wrote it could resolve, because the
// process that reads it is usually a systemd timer, and sometimes the
// boot-time reconcile after the machine was power-cycled by an operator
// who could no longer reach it.
type Pending struct {
	Token     string          `json:"token"`
	Unit      string          `json:"unit"`
	Binary    string          `json:"binary"`
	CreatedAt time.Time       `json:"created_at"`
	Deadline  time.Time       `json:"deadline"`
	Changes   []PendingChange `json:"changes"`
	Undo      []undoOp        `json:"undo"`
}

// Expired reports whether the confirmation window has closed.
func (p *Pending) Expired(now time.Time) bool { return now.After(p.Deadline) }

// newToken returns an identifier that is unique, sorts by creation
// time, and is safe to embed in a systemd unit name.
func newToken(now time.Time) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("revert: could not generate an identifier for this change: %w", err)
	}
	return fmt.Sprintf("%d-%s", now.UTC().Unix(), hex.EncodeToString(b[:])), nil
}

// validToken guards a token that arrived from outside the process —
// from a command line, or from a filename in the pending directory.
//
// It is a path component and a systemd unit name suffix, so anything
// beyond this alphabet is either a traversal or a way to name a unit
// that is not ours.
func validToken(token string) error {
	if token == "" {
		return fmt.Errorf("%w: no identifier was given", ErrNoPending)
	}
	for _, r := range token {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r == '-':
		default:
			return fmt.Errorf("%w: %q is not an identifier rewind issued", ErrNoPending, redact.SanitizeText(token))
		}
	}
	return nil
}

func pendingPath(dir, token string) string { return filepath.Join(dir, token+".json") }

// writePending records the journal before a single guarded change is
// applied.
//
// Before, not after: if the process is killed between the first write
// and the last, the journal is the only thing that knows how to put the
// machine back. A journal written afterwards would be missing in
// exactly the case it exists for.
func writePending(h Host, dir string, p *Pending) error {
	if err := h.MkdirAll(dir, pendingDirMode); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("revert: could not record how to undo this change: %w", err)
	}
	// Owner is left alone (-1, -1): the journal inherits whoever is
	// running the revert, which is root, and the directory is 0700.
	return h.WriteFile(pendingPath(dir, p.Token), data, pendingFileMode, -1, -1)
}

// readPending loads one journal.
func readPending(h Host, dir, token string) (*Pending, error) {
	if err := validToken(token); err != nil {
		return nil, err
	}
	data, err := h.ReadFile(pendingPath(dir, token))
	if err != nil {
		if os.IsNotExist(unwrapPathErr(err)) {
			return nil, fmt.Errorf("%w: there is nothing waiting under that identifier", ErrNoPending)
		}
		return nil, err
	}
	var p Pending
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("revert: the record of how to undo this change is unreadable: %w", err)
	}
	if p.Token != token {
		return nil, fmt.Errorf("%w: the record under that identifier belongs to a different change", ErrNoPending)
	}
	return &p, nil
}

// listPending returns every journal, oldest first.
func listPending(h Host, dir string) ([]*Pending, error) {
	names, err := h.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(unwrapPathErr(err)) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Pending
	for _, name := range names {
		token, ok := strings.CutSuffix(name, ".json")
		if !ok || validToken(token) != nil {
			continue
		}
		p, err := readPending(h, dir, token)
		if err != nil {
			// One unreadable journal must not hide the others. A
			// machine with a corrupt journal and a valid one still
			// needs the valid one rolled back.
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func removePending(h Host, dir, token string) error {
	if err := h.Remove(pendingPath(dir, token)); err != nil && !os.IsNotExist(unwrapPathErr(err)) {
		return err
	}
	return nil
}

// ConfirmResult reports what a confirmation settled.
type ConfirmResult struct {
	Confirmed []*Pending
}

// Confirm keeps the changes in every open confirmation window and
// cancels their automatic rollback.
//
// It confirms every open window rather than taking an identifier,
// because the operator running it has just proved the thing the window
// was testing for: they can still reach the machine. Asking them to
// find and type an identifier at that moment — possibly on a phone,
// possibly through a console — would be asking for the one thing they
// are least able to do.
func Confirm(ctx context.Context, opts Options) (*ConfirmResult, error) {
	h, dir, _ := confirmEnv(opts)
	pendings, err := listPending(h, dir)
	if err != nil {
		return nil, err
	}
	if len(pendings) == 0 {
		return nil, ErrNoPending
	}

	res := &ConfirmResult{}
	for _, p := range pendings {
		if err := cancelConfirmTimer(ctx, h, p.Unit); err != nil {
			// The timer could not be stopped, so the rollback may still
			// fire. Leaving the journal in place is the safe direction:
			// a rollback that runs is recoverable, a rollback that runs
			// with no journal is not.
			return nil, fmt.Errorf("%w — your change has NOT been confirmed, and may still be undone when the timer fires", err)
		}
		if err := removePending(h, dir, p.Token); err != nil {
			return nil, err
		}
		res.Confirmed = append(res.Confirmed, p)
	}
	return res, nil
}

// Status returns every open confirmation window.
func Status(opts Options) ([]*Pending, error) {
	h, dir, _ := confirmEnv(opts)
	return listPending(h, dir)
}

// RollbackResult reports what a rollback put back.
type RollbackResult struct {
	RolledBack []*Pending
	// Failures names the windows that could not be fully restored, with
	// their journals deliberately left in place.
	Failures map[string]string
}

// Rollback undoes one confirmation window's changes.
//
// This is what the timer runs when nobody confirmed, and it is the
// reason the whole rail exists: it executes in a process the operator's
// dead SSH session knows nothing about.
func Rollback(ctx context.Context, opts Options, token string) (*RollbackResult, error) {
	h, dir, e := confirmEnv(opts)
	p, err := readPending(h, dir, token)
	if err != nil {
		return nil, err
	}
	return rollbackAll(ctx, h, dir, e, []*Pending{p})
}

// RollbackExpired undoes every confirmation window whose deadline has
// passed.
//
// The boot-time reconcile unit runs this. A transient timer does not
// survive a reboot, and rebooting is what an operator does when they
// can no longer reach the machine — so without this, the guard would be
// missing in the single scenario it was built for.
func RollbackExpired(ctx context.Context, opts Options) (*RollbackResult, error) {
	h, dir, e := confirmEnv(opts)
	all, err := listPending(h, dir)
	if err != nil {
		return nil, err
	}
	now := e.now()
	var due []*Pending
	for _, p := range all {
		if p.Expired(now) {
			due = append(due, p)
		}
	}
	return rollbackAll(ctx, h, dir, e, due)
}

func rollbackAll(ctx context.Context, h Host, dir string, e *runEnv, pendings []*Pending) (*RollbackResult, error) {
	res := &RollbackResult{Failures: map[string]string{}}
	for _, p := range pendings {
		if err := replayUndo(ctx, e, p.Undo); err != nil {
			// The journal stays. A window rewind could not fully undo is
			// one an operator has to look at, and deleting the only
			// record of what was changed would take that away from them.
			res.Failures[p.Token] = err.Error()
			continue
		}
		_ = cancelConfirmTimer(ctx, h, p.Unit)
		if err := removePending(h, dir, p.Token); err != nil {
			res.Failures[p.Token] = err.Error()
			continue
		}
		res.RolledBack = append(res.RolledBack, p)
	}
	return res, nil
}

// confirmEnv builds the minimal environment confirm and rollback need.
// Neither opens the store: a rollback has to work on a machine where
// the store is unreadable, because "the store is broken" and "I am
// locked out" are not mutually exclusive.
func confirmEnv(opts Options) (Host, string, *runEnv) {
	h := opts.Host
	if h == nil {
		h = NewHost()
	}
	dir := opts.PendingDir
	if dir == "" {
		dir = DefaultPendingDir
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	cd, err := newConfigsDomain(opts.Config.Configs)
	if err != nil {
		// A malformed watch list must not stop a rollback. Falling back
		// to the built-in set keeps every default path guarded, and the
		// only paths it gives up are ones the operator added — which
		// this rollback could not have written in the first place,
		// since the apply that wrote it used the same broken list.
		cd, _ = newConfigsDomain(config.Configs{})
	}
	return h, dir, &runEnv{host: h, cfg: opts.Config, configs: cd, now: now, pendingDir: dir}
}
