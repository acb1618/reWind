package narrate

import (
	"fmt"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// cronSubjectPhrase describes what kind of scheduled job this is, for
// use inside a sentence, favouring the specifics an operator would
// actually want to know: who it runs as and how often.
func cronSubjectPhrase(key model.ItemKey, attrs model.Attrs) string {
	s := string(key)
	switch {
	case strings.HasPrefix(s, "cron:timer:"):
		return fmt.Sprintf("the systemd timer %s", strings.TrimPrefix(s, "cron:timer:"))
	case strings.HasPrefix(s, "cron:periodic:"):
		return fmt.Sprintf("the %s periodic job %s", orUnknown(attrs["period"]), orUnknown(attrs["name"]))
	default:
		user := attrs["user"]
		if user == "root" {
			return "a scheduled job running as root"
		}
		if user != "" {
			return fmt.Sprintf("a scheduled job running as %s", user)
		}
		return "a scheduled job"
	}
}

// cronFileHint names where a job's line lives, for a fix hint: the
// system or drop-in file it was read from, or a per-user crontab when
// the collector recorded no file (crontab -u <user> is how a human
// edits that one, not a path).
func cronFileHint(attrs model.Attrs) string {
	if f := attrs["file"]; f != "" {
		return f
	}
	if u := attrs["user"]; u != "" {
		return fmt.Sprintf("%s's crontab (crontab -u %s -e)", u, u)
	}
	return "the relevant crontab"
}

var cronTemplates = map[model.ChangeKind]template{
	model.KindCronAdded: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A new scheduled job appeared: %s.", cronSubjectPhrase(c.Subject, c.After)),
			Detail:   fmt.Sprintf("New entry, schedule %s, command: %s. Did not exist before this snapshot.", orUnknown(afterAttr(c, "schedule")), orUnknown(afterAttr(c, "command"))),
			Blast:    "Whatever command this job runs will now execute on its own schedule, unattended, with no one watching.",
			FixHint:  fmt.Sprintf("Remove the line for it from %s (or systemctl disable --now the timer, if this is a systemd timer).", cronFileHint(c.After)),
		}
	},

	model.KindCronRemoved: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A scheduled job disappeared: %s.", cronSubjectPhrase(c.Subject, c.Before)),
			Detail:   fmt.Sprintf("Entry gone, schedule %s, command: %s. It used to run automatically and no longer does.", orUnknown(beforeAttr(c, "schedule")), orUnknown(beforeAttr(c, "command"))),
			Blast:    "Whatever that job used to do on its schedule — a backup, a cleanup, a report — is no longer happening.",
			FixHint:  fmt.Sprintf("Re-add this line to %s: %s %s", cronFileHint(c.Before), orUnknown(beforeAttr(c, "schedule")), orUnknown(beforeAttr(c, "command"))),
		}
	},

	model.KindCronModified: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A scheduled job changed: %s.", cronSubjectPhrase(c.Subject, c.After)),
			Detail: fmt.Sprintf("schedule %s → %s, command %s → %s.",
				orUnknown(beforeAttr(c, "schedule")), orUnknown(afterAttr(c, "schedule")),
				orUnknown(beforeAttr(c, "command")), orUnknown(afterAttr(c, "command"))),
			Blast:   "The next time this job's schedule comes around, it will run a different command, at a different time, or both.",
			FixHint: fmt.Sprintf("Edit %s and restore this line to: %s %s", cronFileHint(c.Before), orUnknown(beforeAttr(c, "schedule")), orUnknown(beforeAttr(c, "command"))),
		}
	},
}
