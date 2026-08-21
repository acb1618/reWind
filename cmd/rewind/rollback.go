package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/revert"
)

// newRollbackCommand builds `rewind rollback`.
//
// This is the other end of the confirmation window, and it is normally
// run by something other than a person: the systemd transient timer
// when nobody confirmed in time, and the boot-time reconcile unit when
// the machine was restarted instead of confirmed. It stays available to
// an operator because a command that only a timer can run is a command
// nobody can debug.
func newRollbackCommand() *cobra.Command {
	var (
		configPath string
		token      string
		expired    bool
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "rollback",
		Short: "Put back a change nobody confirmed",
		Long: "rollback undoes changes that were applied behind a confirmation timer and\n" +
			"never confirmed. The timer runs it for you; you would normally run\n" +
			"`rewind confirm` instead, to keep the change.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if (token == "") == !expired {
				// This one really is misuse, so it keeps its usage text.
				return fmt.Errorf("rollback: give either --pending <id> or --expired, not both and not neither")
			}
			cmd.SilenceUsage = true
			return runRollback(cmd.Context(), cmd.OutOrStdout(), configPath, token, expired, asJSON)
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&token, "pending", "", "the identifier of one waiting change set")
	cmd.Flags().BoolVar(&expired, "expired", false, "put back every change set whose deadline has passed")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON")

	return cmd
}

// runRollback always exits 0 when it has done what it could.
//
// The boot-time unit and the confirmation timer both run this, and
// neither may ever mark the machine unhealthy because rewind had a bad
// day — the same rule `rewind snapshot` follows for the systemd timer
// and the apt hook. A rollback that could not finish reports loudly on
// stdout and leaves its journal in place for a human.
func runRollback(ctx context.Context, out io.Writer, configPath, token string, expired, asJSON bool) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		cfg = config.Default()
	}
	opts := revert.Options{Config: cfg}

	rw := newReportWriter(out)
	var res *revert.RollbackResult
	if expired {
		res, err = revert.RollbackExpired(ctx, opts)
	} else {
		res, err = revert.Rollback(ctx, opts, token)
	}
	if err != nil {
		if errors.Is(err, revert.ErrNoPending) {
			// The window was confirmed before the timer fired. This is
			// the ordinary, happy outcome of a confirmed change.
			rw.println("There is nothing waiting to be put back.")
			return rw.Err()
		}
		return fmt.Errorf("rollback: %w", err)
	}

	if asJSON {
		return encodeJSON(out, map[string]any{
			"rolled_back": pendingsJSON(res.RolledBack),
			"failures":    res.Failures,
		})
	}

	for _, p := range res.RolledBack {
		rw.printf("Nobody confirmed, so rewind put %s back.\n", countChanges(len(p.Changes)))
		for _, c := range p.Changes {
			rw.printf("  #%-4d %s\n", c.ID, c.Display)
		}
	}
	for token, why := range res.Failures {
		rw.printf("rewind could not fully put back the changes recorded as %s: %s\n"+
			"Its record has been left in place so you can see what it was trying to do.\n", token, why)
	}
	if len(res.RolledBack) == 0 && len(res.Failures) == 0 {
		rw.println("There is nothing waiting to be put back.")
	}
	return rw.Err()
}
