package diff

import (
	"strings"

	"github.com/rewind-project/rewind/internal/model"
)

// cronClassifier handles scheduled jobs from all four sources the cron
// collector reads: system crontabs, per-user crontabs, run-parts
// directories, and systemd timers.
//
// It implements pairer because system and user crontab items are keyed
// by line index within their file. Inserting a job at the top of
// /etc/crontab renumbers every job below it, and keyed set difference
// would report the whole file as replaced.
type cronClassifier struct{}

func (cronClassifier) facet() model.FacetKind { return model.FacetCron }

// pair matches positionally-keyed job items by content and leaves the
// identity-keyed families (timers, run-parts entries) to the default.
func (cronClassifier) pair(before, after []model.Item) []pairing {
	// Residual pairing is on: a job whose command was edited without
	// moving should read as one modification, not as a removal and an
	// addition.
	return pairPositional(before, after, isCronJob, cronContentKey, true)
}

// isCronJob reports whether an item's key encodes a line index. Timer
// and periodic keys name the thing itself and are stable.
func isCronJob(key model.ItemKey) bool {
	s := string(key)
	return strings.HasPrefix(s, "cron:") &&
		!strings.HasPrefix(s, "cron:timer:") &&
		!strings.HasPrefix(s, "cron:periodic:")
}

// cronContentKey identifies a job by what it does rather than where it
// sits in the file.
func cronContentKey(it model.Item) string {
	a := it.Attrs
	return strings.Join([]string{a["file"], a["user"], a["schedule"], a["command"]}, "\x00")
}

func (cronClassifier) classify(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		return classification{
			kind:    model.KindCronAdded,
			subject: after.Key,
			display: cronDisplay(after.Key, after.Attrs),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindCronRemoved,
			subject: before.Key,
			display: cronDisplay(before.Key, before.Attrs),
			before:  before.Attrs,
		}, true

	default:
		if !anyChanged(after.Key, before.Attrs, after.Attrs) {
			return classification{}, false
		}
		return classification{
			kind:    model.KindCronModified,
			subject: after.Key,
			display: cronDisplay(after.Key, after.Attrs),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true
	}
}

// cronDisplay names the job. The command is already redacted by the
// collector and sanitized again here.
func cronDisplay(key model.ItemKey, a model.Attrs) string {
	switch {
	case strings.HasPrefix(string(key), "cron:timer:"):
		return displayf("%s (runs %s)", trimPrefix(string(key), "cron:timer:"), a["activates"])
	case strings.HasPrefix(string(key), "cron:periodic:"):
		return displayf("%s (%s)", a["name"], a["period"])
	case a["file"] != "":
		return displayf("%s as %s in %s: %s", a["schedule"], a["user"], a["file"], a["command"])
	default:
		return displayf("%s as %s: %s", a["schedule"], a["user"], a["command"])
	}
}
