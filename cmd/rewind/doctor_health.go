package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

// healthReport is the one-screen verdict `rewind doctor` prints with
// no flags: disk space, store integrity, which collectors apply on
// this machine, whether the apt hook is installed, and whether the
// shipped systemd units are present. Every other doctor mode answers
// one narrow question; this one is the "is this box okay" summary an
// operator runs first.
type healthReport struct {
	Verdict    string           `json:"verdict"`
	Disk       diskCheck        `json:"disk"`
	Store      storeCheck       `json:"store"`
	Collectors []collectorCheck `json:"collectors"`
	Hook       hookCheck        `json:"hook"`
	Systemd    []systemdCheck   `json:"systemd"`
}

type diskCheck struct {
	Path        string  `json:"path"`
	FreeBytes   int64   `json:"free_bytes"`
	FreePercent float64 `json:"free_percent"`
	OK          bool    `json:"ok"`
	Message     string  `json:"message"`
}

type storeCheck struct {
	Path          string `json:"path"`
	Opened        bool   `json:"opened"`
	SnapshotCount int    `json:"snapshot_count"`
	CorruptCount  int    `json:"corrupt_count"`
	OK            bool   `json:"ok"`
	Message       string `json:"message"`
}

type collectorCheck struct {
	Kind      string `json:"kind"`
	Available bool   `json:"available"`
}

type hookCheck struct {
	Installed bool   `json:"installed"`
	Message   string `json:"message"`
}

type systemdCheck struct {
	Unit    string `json:"unit"`
	Present bool   `json:"present"`
	Message string `json:"message"`
}

// diskFreeFloor is the point below which doctor starts telling an
// operator to do something about it. It is deliberately not the same
// mechanism as the free-space floor architecture.md describes for the
// daemon itself — no such prune-then-read-only code exists yet (see
// .claude/rules/testing.md, S9) — this is only doctor noticing early.
const diskFreeFloorBytes = 512 << 20 // 512 MiB
const diskFreeFloorPercent = 5.0

// runDoctorHealth is doctor's default mode: no flags, one screen.
func runDoctorHealth(ctx context.Context, out io.Writer, configPath, storePath string, asJSON bool) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	report := healthReport{
		Disk:       checkDisk(storePath),
		Store:      checkStore(ctx, storePath),
		Collectors: checkCollectors(cfg),
		Hook:       checkHook(),
		Systemd:    checkSystemdUnits(),
	}
	report.Verdict = "OK"
	if !report.Disk.OK || !report.Store.OK {
		report.Verdict = "ATTENTION NEEDED"
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(report)
	}
	return renderHealthReport(out, report)
}

// checkDisk reports free space on the filesystem that holds (or would
// hold) the store. It walks up from storePath if the directory does
// not exist yet, so `rewind doctor` is useful before `rewind init` has
// ever run.
func checkDisk(storePath string) diskCheck {
	path := storePath
	for {
		var st syscall.Statfs_t
		if err := syscall.Statfs(path, &st); err == nil {
			total := int64(st.Blocks) * int64(st.Bsize) //nolint:gosec // G115: a real filesystem's block count fits in int64; this is a diagnostic figure, not a security boundary.
			free := int64(st.Bavail) * int64(st.Bsize)  //nolint:gosec // G115: same as above.
			pct := 0.0
			if total > 0 {
				pct = 100 * float64(free) / float64(total)
			}
			ok := free >= diskFreeFloorBytes && pct >= diskFreeFloorPercent
			msg := fmt.Sprintf("%s free", formatBytes(free))
			if !ok {
				msg = fmt.Sprintf("only %s free — rewind may not be able to take new snapshots soon", formatBytes(free))
			}
			return diskCheck{Path: path, FreeBytes: free, FreePercent: pct, OK: ok, Message: msg}
		}
		parent := parentDir(path)
		if parent == path {
			return diskCheck{Path: storePath, OK: false, Message: "could not determine free disk space"}
		}
		path = parent
	}
}

func parentDir(p string) string {
	trimmed := strings.TrimRight(p, "/")
	i := strings.LastIndex(trimmed, "/")
	if i <= 0 {
		return "/"
	}
	return trimmed[:i]
}

// checkStore opens the store the same way every other command does
// and, if it opens, verifies every indexed snapshot reads back
// cleanly — the same check `doctor --repair` uses to decide whether
// there's anything to repair, without doing the repair.
func checkStore(ctx context.Context, storePath string) storeCheck {
	check := storeCheck{Path: storePath}

	st, err := store.Open(storePath)
	switch {
	case err == nil:
		defer func() { _ = st.Close() }()
	case errors.Is(err, fs.ErrNotExist):
		check.Message = "no store yet — run `rewind init` to create one"
		check.OK = true
		return check
	default:
		check.Message = err.Error()
		return check
	}

	check.Opened = true
	cr, err := st.Verify(ctx)
	if err != nil {
		check.Message = fmt.Sprintf("could not verify: %s", err)
		return check
	}
	check.SnapshotCount = cr.SnapshotCount
	check.CorruptCount = len(cr.Corrupt)
	check.OK = check.CorruptCount == 0
	if check.OK {
		check.Message = fmt.Sprintf("%d snapshot(s), all readable", check.SnapshotCount)
	} else {
		check.Message = fmt.Sprintf("%d of %d snapshot(s) are corrupt — run `rewind doctor --repair`", check.CorruptCount, check.SnapshotCount)
	}
	return check
}

// checkCollectors reports, per facet kind, whether something on this
// machine can produce it — the same Available() check Run makes
// before every snapshot, surfaced so an operator can see why a facet
// is unavailable before it shows up that way in a diff.
//
// Several collectors may claim the same kind (dpkg and rpm both
// report "packages"; see .claude/rules/collectors.md), so this
// collapses to one row per kind, available if any collector for that
// kind is — the same resolution collect.Run performs.
func checkCollectors(cfg config.Config) []collectorCheck {
	order := []string{}
	available := map[string]bool{}
	for _, c := range snapshot.Collectors(cfg.Configs) {
		kind := string(c.Kind())
		if _, seen := available[kind]; !seen {
			order = append(order, kind)
		}
		available[kind] = available[kind] || c.Available()
	}
	out := make([]collectorCheck, 0, len(order))
	for _, kind := range order {
		out = append(out, collectorCheck{Kind: kind, Available: available[kind]})
	}
	return out
}

// checkHook reports whether the apt post-invoke hook is installed —
// informational only, since not every operator wants apt-triggered
// snapshots.
func checkHook() hookCheck {
	data, err := os.ReadFile(aptHookPath) //nolint:gosec // G304: fixed, documented path.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return hookCheck{Installed: false, Message: "not installed — run `rewind hook install` to snapshot after every apt change"}
		}
		return hookCheck{Installed: false, Message: err.Error()}
	}
	if !strings.HasPrefix(string(data), aptHookMarker) {
		return hookCheck{Installed: false, Message: aptHookPath + " exists but was not written by rewind"}
	}
	return hookCheck{Installed: true, Message: "installed"}
}

// rewindSystemdUnits are the units packaging/systemd ships. Checking
// them is informational: a box with no systemd, or an operator who
// only wants manual snapshots, is not unhealthy.
var rewindSystemdUnits = []string{"rewind.timer", "rewind.service"}

func checkSystemdUnits() []systemdCheck {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return []systemdCheck{{Message: "systemd not detected on this machine"}}
	}
	var out []systemdCheck
	for _, unit := range rewindSystemdUnits {
		c := systemdCheck{Unit: unit}
		res, err := exec.Command("systemctl", "is-enabled", unit).Output() //nolint:gosec // G204: fixed argv, no injection.
		state := strings.TrimSpace(string(res))
		switch {
		case err == nil && state != "":
			c.Present = true
			c.Message = state
		default:
			c.Present = false
			c.Message = "not installed"
		}
		out = append(out, c)
	}
	return out
}

func renderHealthReport(out io.Writer, r healthReport) error {
	w := &errWriter{w: out}

	w.printf("rewind doctor: %s", r.Verdict)
	w.printf("")

	w.printf("Disk space: %s", r.Disk.Message)
	w.printf("Store: %s", r.Store.Message)
	w.printf("")

	w.printf("What can be recorded on this machine:")
	for _, c := range r.Collectors {
		state := "not available here"
		if c.Available {
			state = "available"
		}
		w.printf("  %-10s %s", c.Kind, state)
	}
	w.printf("")

	w.printf("apt hook: %s", r.Hook.Message)
	for _, s := range r.Systemd {
		if s.Unit == "" {
			w.printf("systemd: %s", s.Message)
			continue
		}
		w.printf("systemd %s: %s", s.Unit, s.Message)
	}
	w.printf("")
	w.printf("For a detailed audit of what a snapshot would store from your config")
	w.printf("files, run `rewind doctor --show-redactions`.")

	return w.err
}
