package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/diff"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/narrate"
	"github.com/rewind-project/rewind/internal/store"
)

// newDiffCommand builds `rewind diff`.
func newDiffCommand() *cobra.Command {
	var (
		configPath  string
		storePath   string
		since       string
		between     string
		lastSession bool
		verbose     bool
		asJSON      bool
	)

	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Show what changed, in plain language",
		Long: "diff explains what changed between two snapshots. With no flags, it\n" +
			"compares the two most recent snapshots. --since compares the latest\n" +
			"snapshot against the closest one at or before the given duration ago.\n" +
			"--between compares two snapshot ids directly, given as \"<a>,<b>\".",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := windowOpts{since: since, between: between, lastSession: lastSession}
			if err := opts.validate(); err != nil {
				return fmt.Errorf("diff: %w", err)
			}
			return runDiff(cmd.Context(), cmd.OutOrStdout(), configPath, storePath, opts, verbose, asJSON)
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")
	cmd.Flags().StringVar(&since, "since", "", "compare the latest snapshot against the closest one at or before this long ago, e.g. 24h")
	cmd.Flags().StringVar(&between, "between", "", "compare two snapshot ids directly, given as \"<a>,<b>\"")
	cmd.Flags().BoolVar(&lastSession, "last-session", false, "compare the two most recent snapshots (session boundaries are not yet tracked; see .claude/rules/daemon.md)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "show the detail, blast radius, and fix hint for every change")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON instead of the plain-language report")

	return cmd
}

// windowOpts holds the raw flag values for which two snapshots to
// compare, before they are resolved against the store.
type windowOpts struct {
	since       string
	between     string
	lastSession bool
}

// validate enforces that at most one selection flag was given —
// nothing about --since, --between, and --last-session makes sense
// combined, and silently picking one would surprise whoever set two.
func (o windowOpts) validate() error {
	set := 0
	for _, s := range []bool{o.since != "", o.between != "", o.lastSession} {
		if s {
			set++
		}
	}
	if set > 1 {
		return errors.New("--since, --between, and --last-session are mutually exclusive")
	}
	return nil
}

func runDiff(ctx context.Context, out io.Writer, configPath, storePath string, opts windowOpts, verbose, asJSON bool) error {
	_ = configPath // diff reads only the store; the config flag exists for symmetry with the other commands.

	st, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("diff: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	beforeID, afterID, err := resolveWindow(ctx, st, opts)
	if err != nil {
		return fmt.Errorf("diff: %w", err)
	}

	before, err := st.Get(ctx, beforeID)
	if err != nil {
		return fmt.Errorf("diff: read snapshot %s: %w", beforeID, err)
	}
	after, err := st.Get(ctx, afterID)
	if err != nil {
		return fmt.Errorf("diff: read snapshot %s: %w", afterID, err)
	}

	report, err := diff.DiffReport(before, after)
	if err != nil {
		return fmt.Errorf("diff: %w", err)
	}

	if asJSON {
		return writeJSON(out, report)
	}
	return writeReport(out, report, verbose)
}

// resolveWindow turns the flags into a concrete pair of snapshot ids.
//
// The default, and --last-session's current behaviour, is the two
// most recent snapshots: SessionID is empty on every snapshot until
// the daemon derives real session boundaries (deferred — see
// .claude/rules/daemon.md), so "the last session" and "the last two
// snapshots" are the same thing today. --last-session is accepted now
// so the command's flag surface does not have to change later.
func resolveWindow(ctx context.Context, st *store.Store, opts windowOpts) (before, after model.SnapshotID, err error) {
	switch {
	case opts.between != "":
		parts := strings.SplitN(opts.between, ",", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return "", "", fmt.Errorf(`--between must be "<a>,<b>"`)
		}
		return model.SnapshotID(strings.TrimSpace(parts[0])), model.SnapshotID(strings.TrimSpace(parts[1])), nil

	case opts.since != "":
		d, err := time.ParseDuration(opts.since)
		if err != nil {
			return "", "", fmt.Errorf("invalid --since duration %q: %w", opts.since, err)
		}
		latest, err := st.List(ctx, store.ListFilter{Limit: 1})
		if err != nil {
			return "", "", fmt.Errorf("list snapshots: %w", err)
		}
		if len(latest) == 0 {
			return "", "", errors.New("no snapshots in the store yet")
		}
		cutoff := latest[0].TakenAt.Add(-d)
		older, err := st.List(ctx, store.ListFilter{Until: &cutoff, Limit: 1})
		if err != nil {
			return "", "", fmt.Errorf("list snapshots: %w", err)
		}
		if len(older) == 0 {
			return "", "", fmt.Errorf("no snapshot found at or before %s", cutoff.Format(time.RFC3339))
		}
		return older[0].ID, latest[0].ID, nil

	default:
		recent, err := st.List(ctx, store.ListFilter{Limit: 2})
		if err != nil {
			return "", "", fmt.Errorf("list snapshots: %w", err)
		}
		if len(recent) < 2 {
			return "", "", errors.New("need at least two snapshots to diff; only one exists so far")
		}
		return recent[1].ID, recent[0].ID, nil
	}
}

// severityOrder ranks CRITICAL first for display, the opposite of
// Severity's zero-value ordering (LOW==0) which exists so the
// underlying uint8 sorts ascending by urgency internally.
var severityOrder = []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow}

func writeReport(out io.Writer, report diff.Report, verbose bool) error {
	rw := newReportWriter(out)
	w := newColorWriter(rw)

	if len(report.Changes) == 0 {
		rw.println("No changes.")
		writeNotes(rw, report)
		return rw.Err()
	}

	byServerity := map[model.Severity][]model.Change{}
	for _, c := range report.Changes {
		byServerity[c.Severity] = append(byServerity[c.Severity], c)
	}

	for _, sev := range severityOrder {
		changes := byServerity[sev]
		if len(changes) == 0 {
			continue
		}
		sort.Slice(changes, func(i, j int) bool { return changes[i].ID < changes[j].ID })

		rw.println()
		w.writeSeverityHeader(sev, len(changes))

		for _, c := range changes {
			n, err := narrate.Render(c)
			if err != nil {
				return fmt.Errorf("render change %d: %w", c.ID, err)
			}
			rw.printf("  #%-4d %s\n", c.ID, n.Headline)
			if verbose {
				rw.printf("        %s\n", n.Detail)
				rw.printf("        Affects: %s\n", n.Blast)
				rw.printf("        Fix:     %s\n", n.FixHint)
			}
		}
	}

	writeNotes(rw, report)
	return rw.Err()
}

// writeNotes prints snapshot-level and per-facet observations: a
// reboot during the window, a facet that could not be fully collected
// on one side. These are not changes, so they never go through
// narrate — they are already plain language by construction.
func writeNotes(rw *reportWriter, report diff.Report) {
	var lines []string
	lines = append(lines, report.Notes...)
	for _, f := range report.Facets {
		if f.Note != "" {
			lines = append(lines, fmt.Sprintf("%s: %s", f.Kind, f.Note))
		}
	}
	if len(lines) == 0 {
		return
	}
	rw.println()
	rw.println("Notes:")
	for _, l := range lines {
		rw.printf("  - %s\n", l)
	}
}

// jsonChange is the --json shape for one change: the identity and
// classification fields a machine consumer needs, flattened together
// with its rendered narrative so a consumer never has to call back
// into rewind to get the plain-language text.
type jsonChange struct {
	ID            int         `json:"id"`
	Kind          string      `json:"kind"`
	Facet         string      `json:"facet"`
	Subject       string      `json:"subject"`
	Display       string      `json:"display"`
	Severity      string      `json:"severity"`
	Reversibility string      `json:"reversibility"`
	Before        model.Attrs `json:"before,omitempty"`
	After         model.Attrs `json:"after,omitempty"`
	Headline      string      `json:"headline"`
	Detail        string      `json:"detail"`
	Blast         string      `json:"blast"`
	FixHint       string      `json:"fix_hint"`
}

type jsonFacetObservation struct {
	Kind                string `json:"kind"`
	BeforeStatus        string `json:"before_status"`
	AfterStatus         string `json:"after_status"`
	Comparable          bool   `json:"comparable"`
	DeletionsSuppressed bool   `json:"deletions_suppressed"`
	SuppressedDeletions int    `json:"suppressed_deletions"`
	Note                string `json:"note,omitempty"`
}

type jsonReport struct {
	From         string                 `json:"from"`
	To           string                 `json:"to"`
	Changes      []jsonChange           `json:"changes"`
	Facets       []jsonFacetObservation `json:"facets"`
	UnknownAttrs []string               `json:"unknown_attrs,omitempty"`
	Notes        []string               `json:"notes,omitempty"`
}

func writeJSON(out io.Writer, report diff.Report) error {
	jr := jsonReport{
		From:         string(report.From),
		To:           string(report.To),
		UnknownAttrs: report.UnknownAttrs,
		Notes:        report.Notes,
	}
	for _, c := range report.Changes {
		n, err := narrate.Render(c)
		if err != nil {
			return fmt.Errorf("render change %d: %w", c.ID, err)
		}
		jr.Changes = append(jr.Changes, jsonChange{
			ID: c.ID, Kind: string(c.Kind), Facet: string(c.Facet), Subject: string(c.Subject), Display: c.Display,
			Severity: c.Severity.String(), Reversibility: c.Reversibility.String(),
			Before: c.Before, After: c.After,
			Headline: n.Headline, Detail: n.Detail, Blast: n.Blast, FixHint: n.FixHint,
		})
	}
	for _, f := range report.Facets {
		jr.Facets = append(jr.Facets, jsonFacetObservation{
			Kind: string(f.Kind), BeforeStatus: string(f.BeforeStatus), AfterStatus: string(f.AfterStatus),
			Comparable: f.Comparable, DeletionsSuppressed: f.DeletionsSuppressed,
			SuppressedDeletions: f.SuppressedDeletions, Note: f.Note,
		})
	}

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(jr)
}

// colorWriter prints severity headers, colouring them when stdout is
// a terminal and colour has not been explicitly disabled. Detection,
// not configuration: there is no --color flag, matching every other
// command in this codebase, which take no output-styling flags today.
type colorWriter struct {
	rw    *reportWriter
	color bool
}

func newColorWriter(rw *reportWriter) *colorWriter {
	color := false
	if f, ok := rw.w.(*os.File); ok && os.Getenv("NO_COLOR") == "" {
		color = isatty.IsTerminal(f.Fd()) || isatty.IsCygwinTerminal(f.Fd())
	}
	return &colorWriter{rw: rw, color: color}
}

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiRed    = "\033[31m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

func severityColor(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical:
		return ansiBold + ansiRed
	case model.SeverityHigh:
		return ansiRed
	case model.SeverityMedium:
		return ansiYellow
	default:
		return ansiCyan
	}
}

func (w *colorWriter) writeSeverityHeader(sev model.Severity, count int) {
	label := strings.ToUpper(sev.String())
	if w.color {
		w.rw.printf("%s%s (%d)%s\n", severityColor(sev), label, count, ansiReset)
		return
	}
	w.rw.printf("%s (%d)\n", label, count)
}
