package collect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// cronPeriodicDirs are the run-parts directories whose entries are
// scheduled implicitly by /etc/crontab's run-parts lines, rather than
// carrying their own schedule syntax.
var cronPeriodicDirs = []string{"hourly", "daily", "weekly", "monthly"}

// cronAssignmentRE matches a crontab environment assignment line
// (e.g. "SHELL=/bin/sh", "PATH=/usr/bin:/bin"), which is not a job.
var cronAssignmentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

// systemdTimer is one row of `systemctl list-timers --all -o json`.
// Next/Left/Last/Passed are volatile scheduling detail and are kept
// out of Attrs (see the Meta field's doc comment in internal/model).
type systemdTimer struct {
	Next      string `json:"next"`
	Left      string `json:"left"`
	Last      string `json:"last"`
	Passed    string `json:"passed"`
	Unit      string `json:"unit"`
	Activates string `json:"activates"`
}

// CronCollector collects scheduled work: /etc/crontab, /etc/cron.d/*,
// the run-parts periodic directories, every login user's personal
// crontab, and systemd timers.
type CronCollector struct {
	exec     execFunc
	lookPath lookPathFunc
	readFile readFileFunc
	readDir  readDirFunc
}

// NewCronCollector returns a CronCollector that reads the real
// filesystem and shells out to the real crontab and systemctl
// binaries.
func NewCronCollector() *CronCollector {
	return &CronCollector{
		exec:     realExec,
		lookPath: exec.LookPath,
		readFile: safeReadFile,
		readDir:  realReadDir,
	}
}

// Kind identifies this collector's facet as cron.
func (c *CronCollector) Kind() model.FacetKind { return model.FacetCron }

// Available always returns true: /etc/passwd is present on every
// Linux system this daemon targets, and every other source here is
// optional and simply contributes nothing when absent.
func (c *CronCollector) Available() bool { return true }

// Collect gathers system crontabs, periodic run-parts entries,
// per-user crontabs, and systemd timers into one cron facet. Each
// source is independent: a failure in one does not prevent the
// others from being reported.
func (c *CronCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()
	var items []model.Item
	var errs []string

	if b, err := c.readOptional("/etc/crontab"); err != nil {
		errs = append(errs, fmt.Sprintf("/etc/crontab: %v", err))
	} else if b != nil {
		items = append(items, parseCronFile("/etc/crontab", b, true)...)
	}

	if entries, err := c.readOptionalDir("/etc/cron.d"); err != nil {
		errs = append(errs, fmt.Sprintf("/etc/cron.d: %v", err))
	} else {
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			path := "/etc/cron.d/" + e.Name()
			b, err := c.readFile(path)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", path, err))
				continue
			}
			items = append(items, parseCronFile(path, b, true)...)
		}
	}

	for _, period := range cronPeriodicDirs {
		dir := "/etc/cron." + period
		entries, err := c.readOptionalDir(dir)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", dir, err))
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			items = append(items, model.Item{
				Key:   model.ItemKey(fmt.Sprintf("cron:periodic:%s:%s", period, e.Name())),
				Attrs: model.Attrs{"period": period, "name": e.Name()},
			})
		}
	}

	if _, lerr := c.lookPath("crontab"); lerr == nil {
		passwdB, err := c.readOptional("/etc/passwd")
		if err != nil {
			errs = append(errs, fmt.Sprintf("/etc/passwd: %v", err))
		} else if passwdB != nil {
			for _, u := range parsePasswd(passwdB) {
				if !u.hasLoginShell() {
					continue
				}
				out, err := c.exec(ctx, "crontab", "-l", "-u", u.Name)
				if err != nil {
					// No personal crontab is the overwhelmingly common
					// case (crontab -l exits non-zero); not an error
					// worth surfacing.
					continue
				}
				items = append(items, parseCronFile("user:"+u.Name, out, false)...)
			}
		}
	}

	if _, lerr := c.lookPath("systemctl"); lerr == nil {
		out, err := c.exec(ctx, "systemctl", "list-timers", "--all", "-o", "json")
		if err != nil {
			errs = append(errs, fmt.Sprintf("systemctl list-timers: %v", err))
		} else {
			timerItems, perr := parseSystemdTimers(out)
			if perr != nil {
				errs = append(errs, fmt.Sprintf("systemctl list-timers: %v", perr))
			}
			items = append(items, timerItems...)
		}
	}

	return buildFacet(model.FacetCron, items, errs, started), nil
}

// readOptional reads path, treating a not-exist error as "nothing
// here" (nil, nil) rather than a collection failure, since most of
// these paths are legitimately absent on a given system.
func (c *CronCollector) readOptional(path string) ([]byte, error) {
	b, err := c.readFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return b, nil
}

// readOptionalDir lists dir, treating a not-exist error as "nothing
// here" (nil, nil) rather than a collection failure.
func (c *CronCollector) readOptionalDir(dir string) ([]os.DirEntry, error) {
	entries, err := c.readDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return entries, nil
}

// parseCronFile parses crontab-syntax content into job items, one per
// non-comment, non-assignment line. When hasUserField is true (system
// crontabs: /etc/crontab, /etc/cron.d/*) the sixth field is the
// running user and items key under "cron:system:<source>:<n>";
// otherwise (a personal `crontab -l` listing) items key under
// "cron:user:<source>:<n>", source being "user:<name>" with the
// "user:" prefix already stripped for the key by the caller's naming.
func parseCronFile(source string, content []byte, hasUserField bool) []model.Item {
	var items []model.Item
	idx := 0

	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || cronAssignmentRE.MatchString(line) {
			continue
		}

		fields := strings.Fields(line)
		var schedule, user, command string
		if strings.HasPrefix(fields[0], "@") {
			schedule = fields[0]
			fields = fields[1:]
		} else if len(fields) >= 5 {
			schedule = strings.Join(fields[:5], " ")
			fields = fields[5:]
		} else {
			continue
		}
		if hasUserField {
			if len(fields) < 1 {
				continue
			}
			user, fields = fields[0], fields[1:]
		}
		command = strings.Join(fields, " ")
		if command == "" {
			continue
		}

		// A cron command is file content in every sense that
		// matters: "--password=..." in a crontab is not
		// hypothetical, and it would otherwise be stored verbatim.
		// It routes through the same redaction boundary as every
		// other collector's file content.
		attrs := model.Attrs{"schedule": schedule, "command": redact.RedactText(command)}
		var key model.ItemKey
		if hasUserField {
			attrs["file"] = source
			attrs["user"] = user
			key = model.ItemKey(fmt.Sprintf("cron:system:%s:%d", source, idx))
		} else {
			attrs["user"] = strings.TrimPrefix(source, "user:")
			key = model.ItemKey(fmt.Sprintf("cron:%s:%d", source, idx))
		}
		items = append(items, model.Item{Key: key, Attrs: attrs})
		idx++
	}
	return items
}

// parseSystemdTimers parses `systemctl list-timers --all -o json`
// output into timer items.
func parseSystemdTimers(out []byte) ([]model.Item, error) {
	var timers []systemdTimer
	if err := json.Unmarshal(out, &timers); err != nil {
		return nil, err
	}
	items := make([]model.Item, 0, len(timers))
	for _, t := range timers {
		if t.Unit == "" {
			continue
		}
		items = append(items, model.Item{
			Key:   model.ItemKey(fmt.Sprintf("cron:timer:%s", t.Unit)),
			Attrs: model.Attrs{"activates": t.Activates},
			Meta: model.Meta{
				"next":   t.Next,
				"left":   t.Left,
				"last":   t.Last,
				"passed": t.Passed,
			},
		})
	}
	return items, nil
}
