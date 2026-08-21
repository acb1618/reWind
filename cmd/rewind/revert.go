package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/diff"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/narrate"
	"github.com/rewind-project/rewind/internal/revert"
	"github.com/rewind-project/rewind/internal/store"
)

// newRevertCommand builds `rewind revert`.
//
// Two things about this flag set are load-bearing rather than
// stylistic. There is no flag that selects every change — reverting is
// something you do to named changes, one at a time, and rail 2 has no
// "all" value to expose. And --apply is what makes anything happen at
// all: without it the command reads the machine, prints what it would
// do, and stops.
func newRevertCommand() *cobra.Command {
	var (
		configPath  string
		storePath   string
		since       string
		between     string
		lastSession bool
		changes     []string
		apply       bool
		force       bool
		noReload    bool
		asJSON      bool
	)

	cmd := &cobra.Command{
		Use:   "revert --change <ids>",
		Short: "Put chosen changes back, after showing you exactly what that means",
		Long: "revert undoes changes you name by number, as `rewind diff` printed them.\n\n" +
			"On its own it changes nothing: it prints what it would do and stops.\n" +
			"Add --apply to carry it out. There is no flag that reverts everything.",
		RunE: func(cmd *cobra.Command, args []string) error {
			// A refusal is not misuse. Drift, a kind rewind will not
			// undo, a configuration that failed its own checker — each
			// is a real answer to a correctly typed command, and burying
			// it under a flag listing makes the one line that matters
			// harder to find. Set here rather than on the command so
			// that a mistyped flag, which fails before this runs, still
			// gets the usage that would actually help.
			cmd.SilenceUsage = true
			ids, err := parseChangeIDs(changes)
			if err != nil {
				return err
			}
			opts := windowOpts{since: since, between: between, lastSession: lastSession}
			if err := opts.validate(); err != nil {
				return fmt.Errorf("revert: %w", err)
			}
			return runRevert(cmd.Context(), cmd.OutOrStdout(), revertFlags{
				configPath: configPath, storePath: storePath, window: opts,
				ids: ids, apply: apply, force: force, noReload: noReload, asJSON: asJSON,
			})
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")
	cmd.Flags().StringVar(&since, "since", "", "compare the latest snapshot against the closest one at or before this long ago, e.g. 24h")
	cmd.Flags().StringVar(&between, "between", "", "compare two snapshot ids directly, given as \"<a>,<b>\"")
	cmd.Flags().BoolVar(&lastSession, "last-session", false, "compare the two most recent snapshots")
	cmd.Flags().StringSliceVar(&changes, "change", nil, "which changes to undo, by the numbers `rewind diff` printed, e.g. --change 3,7")
	cmd.Flags().BoolVar(&apply, "apply", false, "actually carry out the revert; without this, nothing on the machine is touched")
	cmd.Flags().BoolVar(&force, "force", false, "go ahead even though the machine has changed since these changes were recorded. This skips that check and nothing else — validation, the confirmation timer, and the refusals all still apply")
	cmd.Flags().BoolVar(&noReload, "no-reload", false, "restore files without telling the owning service to re-read them")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON instead of the plain-language report")

	return cmd
}

type revertFlags struct {
	configPath, storePath string
	window                windowOpts
	ids                   []int
	apply, force          bool
	noReload, asJSON      bool
}

// parseChangeIDs turns --change values into numbers, refusing an empty
// selection here as well as in the engine. Two checks for one rule is
// deliberate: this one gives an operator a useful sentence, and the one
// in the engine makes the rule true for every caller of the package.
func parseChangeIDs(raw []string) ([]int, error) {
	var ids []int
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, err := strconv.Atoi(part)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("revert: %q is not a change number. Use the numbers `rewind diff` printed, for example --change 3,7", part)
			}
			ids = append(ids, n)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("revert: name the changes to undo, for example --change 3,7. There is no flag that reverts everything")
	}
	return ids, nil
}

func runRevert(ctx context.Context, out io.Writer, f revertFlags) error {
	cfg, err := config.Load(f.configPath)
	if err != nil {
		return err
	}
	st, err := store.Open(f.storePath)
	if err != nil {
		return fmt.Errorf("revert: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	beforeID, afterID, err := resolveWindow(ctx, st, f.window)
	if err != nil {
		return fmt.Errorf("revert: %w", err)
	}
	before, err := st.Get(ctx, beforeID)
	if err != nil {
		return fmt.Errorf("revert: read snapshot %s: %w", beforeID, err)
	}
	after, err := st.Get(ctx, afterID)
	if err != nil {
		return fmt.Errorf("revert: read snapshot %s: %w", afterID, err)
	}
	report, err := diff.DiffReport(before, after)
	if err != nil {
		return fmt.Errorf("revert: %w", err)
	}

	opts := revert.Options{
		Store: st, Config: cfg, From: beforeID, To: afterID,
		Changes: report.Changes, Select: f.ids,
		Snapshotter: revert.NewSnapshotter(st, cfg),
		Force:       f.force, NoReload: f.noReload,
		// A dry run looks at the machine so it can say up front that a
		// change has already moved. An apply does not need the preview:
		// it checks against the snapshot it is about to take, which is
		// newer than anything this could see.
		PreviewDrift: !f.apply,
	}

	plan, err := revert.Prepare(ctx, opts)
	if err != nil {
		return fmt.Errorf("revert: %w", err)
	}

	if !f.apply {
		if f.asJSON {
			return writeRevertPlanJSON(out, plan)
		}
		return writeRevertPlan(out, plan)
	}

	res, applyErr := revert.Apply(ctx, opts, plan)
	if f.asJSON {
		if err := writeRevertResultJSON(out, res, applyErr); err != nil {
			return err
		}
		return applyErr
	}
	if err := writeRevertResult(out, plan, res); err != nil {
		return err
	}
	return applyErr
}

func writeRevertPlan(out io.Writer, plan *revert.Plan) error {
	rw := newReportWriter(out)
	applicable := plan.Applicable()
	rw.printf("Comparing %s with %s.\n", short(plan.From), short(plan.To))

	if len(applicable) > 0 {
		rw.printf("\nrewind would undo %s:\n", countChanges(len(applicable)))
		for _, pc := range applicable {
			writePlannedChange(rw, pc)
		}
	}

	var held []revert.PlannedChange
	for _, pc := range plan.Changes {
		if pc.Outcome != revert.OutcomeApplicable {
			held = append(held, pc)
		}
	}
	if len(held) > 0 {
		rw.printf("\nrewind would leave %s alone:\n", countChanges(len(held)))
		for _, pc := range held {
			rw.printf("\n  #%-4d %s\n", pc.Change.ID, headlineOf(pc))
			rw.printf("        %s\n", pc.Reason)
			if pc.Manual != "" {
				rw.printf("        To do it yourself: %s\n", pc.Manual)
			}
		}
	}

	if len(plan.Drift) > 0 {
		rw.println("\nThe machine has moved on since these changes were recorded:")
		for _, d := range plan.Drift {
			rw.printf("  #%-4d %s\n", d.ChangeID, d.Note)
		}
		rw.println("\n  Reverting would throw those newer changes away, so rewind will stop")
		rw.println("  unless you add --force.")
	}

	if plan.Guarded {
		rw.printf("\nSome of this could cut you off from this machine. If you go ahead, rewind\n"+
			"will wait for you to run `rewind confirm` within %s and put everything\n"+
			"back automatically if you do not.\n", plan.ConfirmWindow)
	}

	if len(applicable) == 0 {
		rw.println("\nThere is nothing here for rewind to undo for you.")
		return rw.Err()
	}
	rw.println("\nNothing has changed. Add --apply to carry this out.")
	return rw.Err()
}

func writePlannedChange(rw *reportWriter, pc revert.PlannedChange) {
	marker := ""
	if pc.Guarded {
		marker = "   [needs confirming afterwards]"
	}
	rw.printf("\n  #%-4d %s%s\n", pc.Change.ID, headlineOf(pc), marker)
	for _, s := range pc.Steps {
		rw.printf("        - %s\n", s.Description)
		if s.Command != "" {
			rw.printf("          %s\n", s.Command)
		}
	}
	if pc.Validator == "" && hasFileStep(pc) {
		rw.println("        - No checker exists for this file, so rewind will restore it without one.")
	}
}

func hasFileStep(pc revert.PlannedChange) bool {
	for _, s := range pc.Steps {
		if s.Kind == revert.StepWrite {
			return true
		}
	}
	return false
}

func writeRevertResult(out io.Writer, plan *revert.Plan, res *revert.Result) error {
	rw := newReportWriter(out)
	if res == nil {
		return nil
	}
	if res.PreRevertSnapshot != "" {
		rw.printf("Recorded how the machine looked first, as %s.\n"+
			"If this revert turns out to be wrong, that is what to compare against.\n\n",
			short(res.PreRevertSnapshot))
	}
	for _, cr := range res.Changes {
		rw.printf("  #%-4d %-14s %s\n", cr.ID, statusWord(cr.Status), cr.Display)
		if cr.Err != "" {
			rw.printf("        %s\n", cr.Err)
		}
	}
	if res.Pending != nil {
		rw.printf("\nThis could cut you off from this machine.\n"+
			"Run `rewind confirm` within %s, from a session you can still use.\n"+
			"If you do not, rewind puts all of it back by itself — including if you\n"+
			"lose the connection or restart the machine.\n",
			res.Pending.Deadline.Sub(res.Pending.CreatedAt))
	}
	_ = plan
	return rw.Err()
}

// statusWord renders a status the way an operator would say it.
func statusWord(s revert.ChangeStatus) string {
	switch s {
	case revert.StatusApplied:
		return "undone"
	case revert.StatusRolledBack:
		return "failed"
	case revert.StatusIncomplete:
		return "NEEDS YOU"
	case revert.StatusNotAttempted:
		return "not started"
	default:
		return "left alone"
	}
}

func headlineOf(pc revert.PlannedChange) string {
	if n, err := narrate.Render(pc.Change); err == nil {
		return n.Headline
	}
	return pc.Display
}

func countChanges(n int) string {
	if n == 1 {
		return "1 change"
	}
	return fmt.Sprintf("%d changes", n)
}

func short(id model.SnapshotID) string {
	if len(id) > 12 {
		return string(id[:12])
	}
	return string(id)
}

// --- JSON surface ---

type jsonStep struct {
	Description string `json:"description"`
	Path        string `json:"path,omitempty"`
	Command     string `json:"command,omitempty"`
}

type jsonPlannedChange struct {
	ID        int        `json:"id"`
	Kind      string     `json:"kind"`
	Display   string     `json:"display"`
	Outcome   string     `json:"outcome"`
	Reason    string     `json:"reason,omitempty"`
	Manual    string     `json:"manual,omitempty"`
	Guarded   bool       `json:"guarded"`
	Validator string     `json:"validator,omitempty"`
	Steps     []jsonStep `json:"steps,omitempty"`
}

type jsonPlan struct {
	From          string              `json:"from"`
	To            string              `json:"to"`
	DryRun        bool                `json:"dry_run"`
	Guarded       bool                `json:"guarded"`
	ConfirmWindow string              `json:"confirm_window"`
	Changes       []jsonPlannedChange `json:"changes"`
	Drift         []jsonDrift         `json:"drift,omitempty"`
}

type jsonDrift struct {
	ChangeID int    `json:"change_id"`
	Note     string `json:"note"`
}

func writeRevertPlanJSON(out io.Writer, plan *revert.Plan) error {
	jp := jsonPlan{
		From: string(plan.From), To: string(plan.To), DryRun: true,
		Guarded: plan.Guarded, ConfirmWindow: plan.ConfirmWindow.String(),
	}
	for _, pc := range plan.Changes {
		jc := jsonPlannedChange{
			ID: pc.Change.ID, Kind: string(pc.Change.Kind), Display: pc.Display,
			Outcome: pc.Outcome.String(), Reason: pc.Reason, Manual: pc.Manual,
			Guarded: pc.Guarded, Validator: pc.Validator,
		}
		for _, s := range pc.Steps {
			jc.Steps = append(jc.Steps, jsonStep{Description: s.Description, Path: s.Path, Command: s.Command})
		}
		jp.Changes = append(jp.Changes, jc)
	}
	for _, d := range plan.Drift {
		jp.Drift = append(jp.Drift, jsonDrift{ChangeID: d.ChangeID, Note: d.Note})
	}
	return encodeJSON(out, jp)
}

type jsonChangeResult struct {
	ID      int    `json:"id"`
	Kind    string `json:"kind"`
	Display string `json:"display"`
	Status  string `json:"status"`
	Err     string `json:"error,omitempty"`
}

type jsonResult struct {
	PreRevertSnapshot string             `json:"pre_revert_snapshot,omitempty"`
	Changes           []jsonChangeResult `json:"changes"`
	Pending           *jsonPending       `json:"pending,omitempty"`
	Error             string             `json:"error,omitempty"`
}

func writeRevertResultJSON(out io.Writer, res *revert.Result, applyErr error) error {
	jr := jsonResult{}
	if res != nil {
		jr.PreRevertSnapshot = string(res.PreRevertSnapshot)
		for _, cr := range res.Changes {
			jr.Changes = append(jr.Changes, jsonChangeResult{
				ID: cr.ID, Kind: string(cr.Kind), Display: cr.Display,
				Status: cr.Status.String(), Err: cr.Err,
			})
		}
		jr.Pending = pendingJSON(res.Pending)
	}
	if applyErr != nil {
		jr.Error = applyErr.Error()
	}
	return encodeJSON(out, jr)
}

func encodeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
