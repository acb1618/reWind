package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/revert"
)

// newConfirmCommand builds `rewind confirm`.
//
// It takes no identifier. An operator running this has just proved the
// thing the confirmation window was testing for — that they can still
// reach the machine — and asking them to find and type an identifier at
// that moment, possibly through a console, would be asking for the one
// thing they may be least able to do.
func newConfirmCommand() *cobra.Command {
	var (
		configPath string
		status     bool
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "confirm",
		Short: "Keep a change that is waiting to be confirmed",
		Long: "confirm keeps changes that rewind applied behind a timer because they\n" +
			"could have cut you off from this machine. Running it means you are still\n" +
			"here, so the automatic undo is cancelled.\n\n" +
			"Run `rewind confirm --status` to see what is waiting and how long is left.",
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			return runConfirm(cmd.Context(), cmd.OutOrStdout(), configPath, status, asJSON)
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().BoolVar(&status, "status", false, "show what is waiting to be confirmed without confirming it")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON")

	return cmd
}

func runConfirm(ctx context.Context, out io.Writer, configPath string, status, asJSON bool) error {
	// A missing or malformed configuration must not stand between an
	// operator and the command that keeps them logged in. Confirming
	// reads no watched paths and writes no files, so the defaults are
	// enough.
	cfg, err := config.Load(configPath)
	if err != nil {
		cfg = config.Default()
	}
	opts := revert.Options{Config: cfg}

	if status {
		pendings, err := revert.Status(opts)
		if err != nil {
			return fmt.Errorf("confirm: %w", err)
		}
		return writePendingStatus(out, pendings, asJSON)
	}

	rw := newReportWriter(out)
	res, err := revert.Confirm(ctx, opts)
	if err != nil {
		if errors.Is(err, revert.ErrNoPending) {
			rw.println("There is nothing waiting to be confirmed.")
			return rw.Err()
		}
		return fmt.Errorf("confirm: %w", err)
	}

	if asJSON {
		return encodeJSON(out, map[string]any{"confirmed": pendingsJSON(res.Confirmed)})
	}
	for _, p := range res.Confirmed {
		rw.printf("Kept %s. They will not be undone.\n", countChanges(len(p.Changes)))
		for _, c := range p.Changes {
			rw.printf("  #%-4d %s\n", c.ID, c.Display)
		}
	}
	return rw.Err()
}

func writePendingStatus(out io.Writer, pendings []*revert.Pending, asJSON bool) error {
	rw := newReportWriter(out)
	if asJSON {
		return encodeJSON(out, map[string]any{"pending": pendingsJSON(pendings)})
	}
	if len(pendings) == 0 {
		rw.println("There is nothing waiting to be confirmed.")
		return rw.Err()
	}
	now := time.Now()
	for _, p := range pendings {
		left := p.Deadline.Sub(now).Truncate(time.Second)
		if left <= 0 {
			rw.printf("%s are past their deadline and are being put back.\n", countChanges(len(p.Changes)))
		} else {
			rw.printf("%s will be put back in %s unless you run `rewind confirm`.\n", countChanges(len(p.Changes)), left)
		}
		for _, c := range p.Changes {
			rw.printf("  #%-4d %s\n", c.ID, c.Display)
		}
	}
	return rw.Err()
}

type jsonPending struct {
	Token     string             `json:"token"`
	CreatedAt time.Time          `json:"created_at"`
	Deadline  time.Time          `json:"deadline"`
	Changes   []jsonChangeResult `json:"changes"`
}

func pendingJSON(p *revert.Pending) *jsonPending {
	if p == nil {
		return nil
	}
	jp := &jsonPending{Token: p.Token, CreatedAt: p.CreatedAt, Deadline: p.Deadline}
	for _, c := range p.Changes {
		jp.Changes = append(jp.Changes, jsonChangeResult{ID: c.ID, Kind: c.Kind, Display: c.Display})
	}
	return jp
}

func pendingsJSON(ps []*revert.Pending) []*jsonPending {
	out := make([]*jsonPending, 0, len(ps))
	for _, p := range ps {
		out = append(out, pendingJSON(p))
	}
	return out
}
