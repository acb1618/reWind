package revert

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/rewind-project/rewind/internal/redact"
)

// undoOpKind names one kind of reversal operation.
type undoOpKind string

const (
	// undoWriteFile puts a file back to recorded bytes, mode and owner,
	// creating it if it is gone.
	undoWriteFile undoOpKind = "write_file"
	// undoRemoveFile deletes a file that did not exist before.
	undoRemoveFile undoOpKind = "remove_file"
	// undoChmodChown restores permissions and ownership without
	// touching content.
	undoChmodChown undoOpKind = "chmod_chown"
	// undoRun executes a command with an explicit argv.
	undoRun undoOpKind = "run"
	// undoReload tells a service to re-read its configuration. It is a
	// separate kind because it is not the inverse of anything — it is
	// the step that has to happen once everything else has been put
	// back, and it runs after every other operation rather than in
	// sequence with them.
	undoReload undoOpKind = "reload"
	// undoUserCrontab installs recorded content as one account's
	// crontab. A personal crontab is not a file rewind writes: where
	// the spool lives and what permissions it needs are cron's
	// business, so it goes back the same way it came out, through the
	// crontab command.
	undoUserCrontab undoOpKind = "user_crontab"
	// undoUfwDeleteRule deletes a ufw rule by its text.
	//
	// It resolves the rule's number at the moment it runs rather than
	// carrying one recorded earlier, because ufw numbers are positions:
	// deleting rule 2 renumbers everything below it, and a number
	// captured minutes ago can easily now name a different rule. On a
	// firewall, deleting the wrong rule is not a cosmetic mistake.
	undoUfwDeleteRule undoOpKind = "ufw_delete_rule"
)

// domainRef names a write domain in a form that survives being written
// to disk and read back by a different process. The confirmation
// timer's rollback runs from a fresh `rewind rollback`, which has no
// access to the domain object the original apply built, and must still
// re-check every path before writing to it.
type domainRef struct {
	Name string `json:"name"`
	// Home scopes an authorized_keys domain to one account.
	Home string `json:"home,omitempty"`
}

// Domain names.
const (
	domainNameConfigs        = "configs"
	domainNameSudoers        = "sudoers"
	domainNameCron           = "cron"
	domainNameAuthorizedKeys = "authorized_keys"
	// domainNameNone marks an operation with no path to guard, such as
	// a command.
	domainNameNone = ""
)

// undoOp is one reversal operation.
//
// It is data rather than a closure on purpose. The same list has to be
// unwound in this process when a change fails halfway, and replayed by
// a completely separate process when a confirmation window expires —
// possibly after a reboot, from the boot-time reconcile unit. Two
// mechanisms for one job would mean the path that only runs when an
// operator is already locked out is the one that never gets exercised.
type undoOp struct {
	Op       undoOpKind `json:"op"`
	Describe string     `json:"describe"`
	Path     string     `json:"path,omitempty"`
	Content  []byte     `json:"content,omitempty"`
	Mode     uint32     `json:"mode,omitempty"`
	UID      int        `json:"uid,omitempty"`
	GID      int        `json:"gid,omitempty"`
	Argv     []string   `json:"argv,omitempty"`
	Domain   domainRef  `json:"domain,omitempty"`
	// User names the account whose crontab an undoUserCrontab restores.
	User string `json:"user,omitempty"`
	// Rule is the firewall rule text an undoUfwDeleteRule looks for.
	Rule string `json:"rule,omitempty"`
}

// undoStack collects reversal operations as a change is applied.
//
// Operations are recorded *before* the action they reverse, not after.
// That ordering is what makes the record trustworthy when the process
// dies: a machine killed between recording and acting has an undo entry
// for something that never happened, which is harmless — putting a file
// back to the bytes it already holds changes nothing, and removing a
// file that was never created is tolerated. A machine killed the other
// way round has an sshd_config it cannot log in through and no record
// of what was there before.
//
// mark separates the change currently being applied from the ones
// already finished, so a failure can unwind exactly this change's work
// and leave the completed ones alone.
type undoStack struct {
	ops  []undoOp
	mark int
	// flush persists the stack after every change to it. It is set when
	// a confirmation window is open, and nil otherwise: a journal on
	// disk is what lets a separate process undo the change, and that
	// only matters when something might have to.
	flush func([]undoOp) error
}

// push records a reversal operation and persists the stack.
//
// The error is not advisory. If the journal cannot be written, the
// caller must not perform the action it describes: doing so would leave
// a change on the machine that nothing knows how to undo, which is the
// exact state the confirmation window exists to make impossible.
func (u *undoStack) push(op undoOp) error {
	u.ops = append(u.ops, op)
	if u.flush == nil {
		return nil
	}
	if err := u.flush(u.ops); err != nil {
		u.ops = u.ops[:len(u.ops)-1]
		return fmt.Errorf("revert: rewind could not record how to undo this, so it will not do it: %w", err)
	}
	return nil
}

// begin marks the start of a change's operations.
func (u *undoStack) begin() { u.mark = len(u.ops) }

// current returns the operations recorded since the last begin.
func (u *undoStack) current() []undoOp { return append([]undoOp(nil), u.ops[u.mark:]...) }

// dropCurrent discards the current change's operations, after they have
// been replayed. What is left is the work of the changes that succeeded.
func (u *undoStack) dropCurrent() {
	u.ops = u.ops[:u.mark]
	if u.flush != nil {
		_ = u.flush(u.ops)
	}
}

// list returns the operations in the order they were pushed.
func (u *undoStack) list() []undoOp { return append([]undoOp(nil), u.ops...) }

// replayUndo puts the machine back.
//
// Two phases, and the split matters. Everything that changes a file
// runs first, in reverse of the order it was done, so the machine
// unwinds the way it was wound. Reloads run afterwards, once, per
// service — because a reload is not the inverse of anything, it is how
// a service learns that a file went back, and issuing one before the
// file is restored would make the service re-read the very content
// being undone.
//
// It keeps going after a failure rather than stopping at the first one.
// That is the opposite of the forward direction's rule, and
// deliberately so: this runs when something has already gone wrong, and
// leaving four files half-restored because the fifth would not chmod is
// worse than restoring four and reporting the fifth. Every failure is
// collected and returned together.
func replayUndo(ctx context.Context, env *runEnv, ops []undoOp) error {
	var failures []string

	for i := len(ops) - 1; i >= 0; i-- {
		if ops[i].Op == undoReload {
			continue
		}
		if err := replayOne(ctx, env, ops[i]); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", ops[i].Describe, err))
		}
	}

	seen := map[string]struct{}{}
	for _, op := range ops {
		if op.Op != undoReload {
			continue
		}
		key := strings.Join(op.Argv, " ")
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if err := replayOne(ctx, env, op); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", op.Describe, err))
		}
	}

	if len(failures) > 0 {
		return fmt.Errorf("revert: could not fully put things back: %s", redact.SanitizeText(joinLines(failures)))
	}
	return nil
}

// replayOne performs a single reversal operation, re-checking the path
// guard first.
//
// Re-checking is not paranoia about our own data: between the forward
// write and this rollback, something may have replaced the target with
// a symbolic link, and a rollback that follows it writes root-owned
// content wherever it points. A path that was safe to change is not
// automatically still safe to change back.
func replayOne(ctx context.Context, env *runEnv, op undoOp) error {
	if op.Path != "" {
		d, err := env.resolveDomain(op.Domain)
		if err != nil {
			return err
		}
		if err := guardPath(env.host, op.Path, d); err != nil {
			return err
		}
	}

	switch op.Op {
	case undoWriteFile:
		return env.host.WriteFile(op.Path, op.Content, os.FileMode(op.Mode), op.UID, op.GID)

	case undoRemoveFile:
		if err := env.host.Remove(op.Path); err != nil {
			if os.IsNotExist(unwrapPathErr(err)) {
				return nil
			}
			return err
		}
		return nil

	case undoChmodChown:
		if err := env.host.Chmod(op.Path, os.FileMode(op.Mode)); err != nil {
			return err
		}
		if op.UID >= 0 && op.GID >= 0 {
			return env.host.Chown(op.Path, op.UID, op.GID)
		}
		return nil

	case undoRun, undoReload:
		if len(op.Argv) == 0 {
			return fmt.Errorf("revert: an undo step recorded no command to run")
		}
		out, err := env.host.Run(ctx, op.Argv[0], op.Argv[1:]...)
		if err != nil {
			return fmt.Errorf("%s: %w", redact.SanitizeText(trimOutput(out)), err)
		}
		return nil

	case undoUserCrontab:
		if err := checkUserName(op.User); err != nil {
			return err
		}
		return installUserCrontab(ctx, env, op.User, op.Content)

	case undoUfwDeleteRule:
		return ufwDeleteRule(ctx, env, op.Rule)

	default:
		return fmt.Errorf("revert: an undo step recorded an operation rewind does not know how to perform")
	}
}
