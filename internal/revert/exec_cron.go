package revert

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// cronExecutor adds, removes, or replaces one line in a crontab.
//
// The cron facet keys its items by position — "cron:system:/etc/crontab:3"
// — so a revert cannot replay items by key the way most facets can:
// inserting a job shifts every key below it. The whole file is rewritten
// instead, and the line to change is found by matching its schedule,
// user and command rather than by the number in the key.
type cronExecutor struct{}

func (cronExecutor) kinds() []model.ChangeKind {
	return []model.ChangeKind{model.KindCronAdded, model.KindCronRemoved, model.KindCronModified}
}

// cronTarget is where one cron item lives and how to write it.
type cronTarget struct {
	// file is set for a system crontab, written directly.
	file string
	// user is set for a personal crontab, installed through the crontab
	// command rather than by touching cron's spool directory. Where the
	// spool lives and what permissions it needs are cron's business,
	// and writing into it directly is how a crontab silently stops
	// running.
	user string
	// hasUserField is true for /etc/crontab and /etc/cron.d, whose
	// lines carry the running user between the schedule and the
	// command.
	hasUserField bool
}

func (cronExecutor) prepare(ctx context.Context, env *runEnv, c model.Change) (*preparation, error) {
	target, err := cronTargetFor(c)
	if err != nil {
		return nil, err
	}

	// A cron command reaches the store through the redactor, exactly
	// like file content does. If a secret was taken out of it, the line
	// rewind holds is not the line that was there, and writing it back
	// would install a broken command — silently, since cron reports
	// nothing until it runs.
	//
	// The kind table does not demote cron for redaction the way it does
	// configs and sudoers, because most cron commands hold no secret
	// and refusing all of them would be worse. So the check lives here,
	// per item, where the answer is actually known.
	for _, attrs := range []model.Attrs{c.Before, c.After} {
		if attrs != nil && redact.ContainsRedaction(attrs["command"]) {
			return nil, fmt.Errorf("%w: this scheduled job's command had a secret taken out of it, so rewind cannot write the line back as it was", ErrRedacted)
		}
	}

	before := cronLine(c.Before, target.hasUserField)
	after := cronLine(c.After, target.hasUserField)

	prep := &preparation{}
	switch c.Kind {
	case model.KindCronAdded:
		prep.steps = []Step{{Kind: StepWrite, Path: target.describe(),
			Description: fmt.Sprintf("Remove the scheduled job %q from %s, which was not there before this change.",
				redact.SanitizeText(after), target.describe())}}
	case model.KindCronRemoved:
		prep.steps = []Step{{Kind: StepWrite, Path: target.describe(),
			Description: fmt.Sprintf("Put the scheduled job %q back into %s, so it starts running on its schedule again.",
				redact.SanitizeText(before), target.describe())}}
	default:
		prep.steps = []Step{{Kind: StepWrite, Path: target.describe(),
			Description: fmt.Sprintf("Change the scheduled job in %s back from %q to %q.",
				target.describe(), redact.SanitizeText(after), redact.SanitizeText(before))}}
	}

	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		return applyCronEdit(ctx, env, undo, target, before, after)
	}
	return prep, nil
}

// cronTargetFor works out which crontab an item lives in, and refuses
// the two shapes that have no line to rewrite.
func cronTargetFor(c model.Change) (cronTarget, error) {
	subject := string(c.Subject)
	attrs := c.After
	if attrs == nil {
		attrs = c.Before
	}

	switch {
	case strings.HasPrefix(subject, "cron:system:"):
		file := attrs["file"]
		if file == "" {
			return cronTarget{}, fmt.Errorf("revert: this scheduled job does not say which file it lives in")
		}
		return cronTarget{file: file, hasUserField: true}, nil

	case strings.HasPrefix(subject, "cron:user:"):
		user := attrs["user"]
		if user == "" {
			return cronTarget{}, fmt.Errorf("revert: this scheduled job does not say whose crontab it belongs to")
		}
		if err := checkUserName(user); err != nil {
			return cronTarget{}, err
		}
		return cronTarget{user: user}, nil

	case strings.HasPrefix(subject, "cron:periodic:"):
		return cronTarget{}, fmt.Errorf("%w: this is a script in one of the /etc/cron.{hourly,daily,weekly,monthly} directories. rewind records that it appeared or went away, but the script itself is not one of the files it keeps, so there is nothing to put back", ErrUnsupported)

	case strings.HasPrefix(subject, "cron:timer:"):
		return cronTarget{}, fmt.Errorf("%w: this is a systemd timer, and changing one means editing the timer's own unit file. Undo it as a configuration change to that file instead", ErrUnsupported)
	}
	return cronTarget{}, fmt.Errorf("revert: this change does not name a scheduled job rewind can rewrite")
}

func (t cronTarget) describe() string {
	if t.user != "" {
		return "the crontab for " + redact.SanitizeText(t.user)
	}
	return redact.SanitizeText(t.file)
}

// cronLine renders an item's attributes back into a crontab line.
func cronLine(attrs model.Attrs, hasUserField bool) string {
	if attrs == nil {
		return ""
	}
	parts := []string{attrs["schedule"]}
	if hasUserField {
		parts = append(parts, attrs["user"])
	}
	parts = append(parts, attrs["command"])
	return strings.Join(parts, " ")
}

// applyCronEdit rewrites one crontab with a line added, removed, or
// replaced, and records how to put the whole file back.
//
// The undo is the entire previous file rather than the inverse edit.
// That is deliberate: a crontab is small, and restoring known bytes is
// exact where re-deriving an inverse edit would have to make the same
// line-matching guess a second time, on a file that has already been
// changed once.
func applyCronEdit(ctx context.Context, env *runEnv, undo *undoStack, t cronTarget, before, after string) error {
	live, restore, err := readCrontab(ctx, env, t)
	if err != nil {
		return err
	}

	updated, err := rewriteCronLines(live, before, after)
	if err != nil {
		return err
	}
	if updated == live {
		return nil
	}

	if err := undo.push(restore); err != nil {
		return err
	}
	return writeCrontab(ctx, env, t, updated)
}

// rewriteCronLines removes the "after" line and puts the "before" line
// in its place, matching on the whole normalised line.
//
// A missing "after" line is an error rather than something to work
// around: it means the job this change describes is not in the file,
// so either it was already dealt with or this is not the file it lives
// in. Appending the old line anyway would leave a duplicate.
func rewriteCronLines(content, before, after string) (string, error) {
	lines := strings.Split(content, "\n")
	trailing := strings.HasSuffix(content, "\n")

	if after != "" {
		idx := -1
		for i, l := range lines {
			if normalizeCronLine(l) == normalizeCronLine(after) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return "", fmt.Errorf("%w: the scheduled job this change describes is no longer in the file, so something else has already changed it", ErrDrift)
		}
		if before == "" {
			lines = append(lines[:idx], lines[idx+1:]...)
		} else {
			lines[idx] = before
		}
	} else if before != "" {
		for _, l := range lines {
			if normalizeCronLine(l) == normalizeCronLine(before) {
				// Already there. Adding it twice would run the job
				// twice.
				return content, nil
			}
		}
		lines = append(lines, before)
	}

	out := strings.Join(lines, "\n")
	if trailing && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	// cron ignores a final line with no newline on some
	// implementations, so a file that ends in a job must end in a
	// newline.
	if !strings.HasSuffix(out, "\n") && strings.TrimSpace(out) != "" {
		out += "\n"
	}
	return out, nil
}

func normalizeCronLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// readCrontab returns the current content and the operation that would
// put it back.
func readCrontab(ctx context.Context, env *runEnv, t cronTarget) (string, undoOp, error) {
	if t.user != "" {
		out, err := env.host.Run(ctx, "crontab", "-u", t.user, "-l")
		if err != nil {
			// An empty crontab exits non-zero on most implementations,
			// which is not a failure — it is "this user has no jobs".
			if !strings.Contains(string(out), "no crontab") {
				return "", undoOp{}, fmt.Errorf("revert: reading the crontab for %s: %s: %w",
					redact.SanitizeText(t.user), redact.SanitizeText(trimOutput(out)), err)
			}
			out = nil
		}
		return string(out), undoOp{
			Op: undoUserCrontab, User: t.user, Content: out,
			Domain:   domainRef{Name: domainNameNone},
			Describe: "put back the crontab for " + redact.SanitizeText(t.user),
		}, nil
	}

	if err := guardPath(env.host, t.file, cronDomain{}); err != nil {
		return "", undoOp{}, err
	}
	live, info, err := readLive(env.host, t.file)
	if err != nil {
		return "", undoOp{}, err
	}
	if live == nil {
		return "", undoOp{
			Op: undoRemoveFile, Path: t.file, Domain: domainRef{Name: domainNameCron},
			Describe: "remove " + redact.SanitizeText(t.file) + " again",
		}, nil
	}
	return string(live), undoOp{
		Op: undoWriteFile, Path: t.file, Content: live,
		Mode: uint32(info.Mode.Perm()), UID: info.UID, GID: info.GID,
		Domain: domainRef{Name: domainNameCron}, Describe: "put " + redact.SanitizeText(t.file) + " back",
	}, nil
}

// writeCrontab installs new content, through the crontab command for a
// personal crontab and directly for a system one.
func writeCrontab(ctx context.Context, env *runEnv, t cronTarget, content string) error {
	if t.user != "" {
		return installUserCrontab(ctx, env, t.user, []byte(content))
	}
	mode := os.FileMode(0o644)
	uid, gid := 0, 0
	if info, err := env.host.Stat(t.file); err == nil {
		mode, uid, gid = info.Mode.Perm(), info.UID, info.GID
	}
	return env.host.WriteFile(t.file, []byte(content), mode, uid, gid)
}

// installUserCrontab hands new content to the crontab command via a
// private staging file.
func installUserCrontab(ctx context.Context, env *runEnv, user string, content []byte) error {
	p, cleanup, err := stageCandidate(env.host, env.stagingDir(), "crontab-"+user, content, 0o600)
	if err != nil {
		return err
	}
	defer cleanup()
	out, err := env.host.Run(ctx, "crontab", "-u", user, p)
	if err != nil {
		return fmt.Errorf("revert: installing the crontab for %s: %s: %w",
			redact.SanitizeText(user), redact.SanitizeText(trimOutput(out)), err)
	}
	return nil
}

// checkUserName refuses an account name that could be read as an option
// or as a path component.
func checkUserName(user string) error {
	if user == "" || strings.HasPrefix(user, "-") || strings.ContainsAny(user, "/\\ \t") {
		return fmt.Errorf("%w: %q is not an account name rewind will act on", ErrUnsafePath, redact.SanitizeText(user))
	}
	if filepath.Base(user) != user {
		return fmt.Errorf("%w: %q is not an account name rewind will act on", ErrUnsafePath, redact.SanitizeText(user))
	}
	return nil
}
