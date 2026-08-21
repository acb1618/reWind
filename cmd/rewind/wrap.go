package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

// newWrapCommand builds `rewind wrap -- <command...>`.
//
// It snapshots before, runs the command with its own argv (never a
// shell string), snapshots after, and prints a facet-level summary of
// what changed — which FacetKinds have a different Digest or Status
// between the two snapshots. This is a placeholder for the real,
// typed diff Step 7's diff engine will produce; it carries no path or
// item detail, so it needs no redaction pass of its own.
func newWrapCommand() *cobra.Command {
	var (
		label      string
		configPath string
		storePath  string
	)

	cmd := &cobra.Command{
		Use:                   "wrap -- <command> [args...]",
		Short:                 "Snapshot before and after running a command",
		DisableFlagsInUseLine: true,
		SilenceUsage:          true,
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash < 0 || dash >= len(args) {
				return fmt.Errorf("wrap: pass the command after --, e.g. `rewind wrap -- claude`")
			}
			return runWrap(cmd.Context(), cmd.OutOrStdout(), configPath, storePath, label, args[dash:])
		},
	}

	cmd.Flags().StringVar(&label, "label", "", "label applied to both the before and after snapshots")
	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")

	return cmd
}

// wrapExitError lets runWrap report the wrapped command's own exit
// code as wrap's exit code, distinct from a genuine wrap failure.
type wrapExitError struct{ code int }

func (e *wrapExitError) Error() string { return fmt.Sprintf("wrapped command exited %d", e.code) }

func runWrap(ctx context.Context, out io.Writer, configPath, storePath, label string, argv []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	st, err := store.Init(storePath)
	if err != nil {
		return fmt.Errorf("wrap: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	before, err := snapshot.Take(ctx, st, cfg, model.TriggerWrapBegin, label)
	if err != nil {
		return fmt.Errorf("wrap: pre-command snapshot: %w", err)
	}

	command := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: running the operator's own named command with explicit argv is wrap's entire purpose — never a shell string, per .claude/rules/collectors.md's no-shell-strings rule.
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	runErr := command.Run()
	exitCode := exitCodeOf(runErr)

	after, err := snapshot.Take(ctx, st, cfg, model.TriggerWrapEnd, label)
	if err != nil {
		return fmt.Errorf("wrap: post-command snapshot: %w", err)
	}

	if err := printFacetSummary(ctx, out, st, before, after, exitCode); err != nil {
		return err
	}

	if exitCode != 0 {
		return &wrapExitError{code: exitCode}
	}
	return nil
}

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if ok := asExitError(err, &exitErr); ok {
		return exitErr.ExitCode()
	}
	return 1
}

func asExitError(err error, target **exec.ExitError) bool {
	ee, ok := err.(*exec.ExitError)
	if !ok {
		return false
	}
	*target = ee
	return true
}

func printFacetSummary(ctx context.Context, out io.Writer, st *store.Store, before, after model.SnapshotID, exitCode int) error {
	beforeSnap, err := st.Get(ctx, before)
	if err != nil {
		return fmt.Errorf("wrap: read before snapshot: %w", err)
	}
	afterSnap, err := st.Get(ctx, after)
	if err != nil {
		return fmt.Errorf("wrap: read after snapshot: %w", err)
	}

	var changed, unchanged []string
	kinds := make(map[model.FacetKind]struct{}, len(afterSnap.Facets))
	for k := range beforeSnap.Facets {
		kinds[k] = struct{}{}
	}
	for k := range afterSnap.Facets {
		kinds[k] = struct{}{}
	}
	for kind := range kinds {
		b, a := beforeSnap.Facets[kind], afterSnap.Facets[kind]
		if b.Status != a.Status || b.Digest != a.Digest {
			changed = append(changed, string(kind))
		} else {
			unchanged = append(unchanged, string(kind))
		}
	}
	sort.Strings(changed)
	sort.Strings(unchanged)

	w := &errWriter{w: out}
	w.printf("wrapped command exited %d", exitCode)
	if len(changed) == 0 {
		w.printf("no facets changed")
	} else {
		w.printf("changed: %s", joinOrNone(changed))
	}
	if len(unchanged) > 0 {
		w.printf("unchanged: %s", joinOrNone(unchanged))
	}
	w.printf("(run a future `rewind diff %s %s` for the full change list once it exists)", before, after)
	return w.err
}

func joinOrNone(ss []string) string {
	if len(ss) == 0 {
		return "(none)"
	}
	out := ss[0]
	for _, s := range ss[1:] {
		out += ", " + s
	}
	return out
}
