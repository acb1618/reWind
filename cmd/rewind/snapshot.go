package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

// programmaticTriggers is the set of triggers this command accepts.
// manual and wrap_* have their own commands with different flag
// shapes (a label, a wrapped command); this one exists for the two
// triggers with nothing more to say than "take a snapshot now": the
// systemd timer and the apt hook.
var programmaticTriggers = map[string]model.Trigger{
	"interval": model.TriggerInterval,
	"apt":      model.TriggerAPT,
}

// newSnapshotCommand builds `rewind snapshot`.
//
// It always exits 0 except for genuine misuse — a bad --trigger
// value, an unreadable config, a store that cannot be opened at all.
// A failure to actually collect and persist a snapshot is logged and
// swallowed: this command is wired into both the systemd timer and
// the apt post-invoke hook, and neither may ever see a failed exit
// status because rewind itself had a bad day. See
// .claude/rules/daemon.md.
func newSnapshotCommand() *cobra.Command {
	var (
		trigger    string
		configPath string
		storePath  string
	)

	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Take one snapshot now",
		Long:  "snapshot records the full state of the machine right now. Used by the\nsystemd timer (--trigger=interval) and the apt hook (--trigger=apt).",
		RunE: func(cmd *cobra.Command, args []string) error {
			t, ok := programmaticTriggers[trigger]
			if !ok {
				return fmt.Errorf("snapshot: --trigger must be one of interval, apt (got %q)", trigger)
			}
			return runSnapshot(cmd.Context(), cmd.OutOrStdout(), configPath, storePath, t)
		},
	}

	cmd.Flags().StringVar(&trigger, "trigger", "", "what caused this snapshot: interval or apt (required)")
	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")

	return cmd
}

func runSnapshot(ctx context.Context, out io.Writer, configPath, storePath string, trigger model.Trigger) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	st, err := store.Init(storePath)
	if err != nil {
		return fmt.Errorf("snapshot: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	id, err := snapshot.Take(ctx, st, cfg, trigger, "")
	if err != nil {
		slog.Error("snapshot failed", "trigger", trigger, "err", err)
		return nil
	}

	_, err = fmt.Fprintln(out, id)
	return err
}
