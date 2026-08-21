package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/store"
)

// newPruneCommand builds `rewind prune`.
//
// Prune only ever removes SQLite index rows — never git objects,
// refs, or history (see .claude/rules/storage.md) — but a pruned
// snapshot still drops out of `rewind list`, `show`, and `diff`, so
// this command asks for --apply before it removes anything, the same
// dry-run-by-default posture revert uses.
func newPruneCommand() *cobra.Command {
	var (
		storePath string
		keepAll   time.Duration
		hourly    time.Duration
		daily     time.Duration
		apply     bool
	)

	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Reclaim old snapshot history from the index",
		Long: "prune keeps every snapshot for --keep-all, then thins to one per hour\n" +
			"for --hourly, then one per day for --daily, then drops the rest — except\n" +
			"any snapshot with a label, which is never pruned regardless of age.\n" +
			"Nothing is removed without --apply.",
		RunE: func(cmd *cobra.Command, args []string) error {
			policy := store.RetentionPolicy{KeepAll: keepAll, Hourly: hourly, Daily: daily}
			return runPrune(cmd.Context(), cmd.OutOrStdout(), storePath, policy, apply)
		},
	}

	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")
	d := store.DefaultRetentionPolicy()
	cmd.Flags().DurationVar(&keepAll, "keep-all", d.KeepAll, "keep every snapshot taken within this long of now")
	cmd.Flags().DurationVar(&hourly, "hourly", d.Hourly, "beyond --keep-all, keep one snapshot per hour within this long of now")
	cmd.Flags().DurationVar(&daily, "daily", d.Daily, "beyond --hourly, keep one snapshot per day within this long of now, then drop the rest")
	cmd.Flags().BoolVar(&apply, "apply", false, "actually delete; without this flag, prune only explains the policy")

	return cmd
}

func runPrune(ctx context.Context, out io.Writer, storePath string, policy store.RetentionPolicy, apply bool) error {
	st, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("prune: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	if !apply {
		w := &errWriter{w: out}
		w.printf("This would keep every snapshot from the last %s, then one per hour", policy.KeepAll)
		w.printf("for %s, then one per day for %s, dropping everything older —", policy.Hourly, policy.Daily)
		w.printf("except any snapshot with a label, which is never dropped.")
		w.printf("")
		w.printf("Nothing has been deleted. Re-run with --apply to reclaim the space.")
		return w.err
	}

	result, err := st.Prune(ctx, policy)
	if err != nil {
		return fmt.Errorf("prune: %w", err)
	}

	_, err = fmt.Fprintf(out, "Looked at %d snapshots: kept %d (%d because they're labelled), removed %d.\n",
		result.Considered, result.Kept, result.KeptLabelled, result.Deleted)
	return err
}
