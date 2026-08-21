package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// newListCommand builds `rewind list`.
func newListCommand() *cobra.Command {
	var (
		storePath string
		label     string
		trigger   string
		since     string
		limit     int
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List snapshots, most recent first",
		RunE: func(cmd *cobra.Command, args []string) error {
			filter := store.ListFilter{Label: label, Trigger: model.Trigger(trigger), Limit: limit}
			if since != "" {
				d, err := time.ParseDuration(since)
				if err != nil {
					return fmt.Errorf("list: --since: %w", err)
				}
				t := time.Now().UTC().Add(-d)
				filter.Since = &t
			}
			return runList(cmd.Context(), cmd.OutOrStdout(), storePath, filter, asJSON)
		},
	}

	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")
	cmd.Flags().StringVar(&label, "label", "", "show only snapshots with this label")
	cmd.Flags().StringVar(&trigger, "trigger", "", "show only snapshots taken by this trigger")
	cmd.Flags().StringVar(&since, "since", "", "show only snapshots taken within this long ago, e.g. 24h")
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum number of snapshots to show")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON instead of a table")

	return cmd
}

func runList(ctx context.Context, out io.Writer, storePath string, filter store.ListFilter, asJSON bool) error {
	st, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("list: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	snaps, err := st.List(ctx, filter)
	if err != nil {
		return fmt.Errorf("list: %w", err)
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(snaps)
	}

	if len(snaps) == 0 {
		_, err := fmt.Fprintln(out, "No snapshots yet. Run `rewind snapshot` to take one.")
		return err
	}

	w := &errWriter{w: out}
	for _, s := range snaps {
		line := fmt.Sprintf("%s  %s  %-9s", s.ID, s.TakenAt.Local().Format("2006-01-02 15:04:05"), s.Trigger)
		if s.Label != "" {
			line += "  " + s.Label
		}
		if s.Status != "" && s.Status != "complete" {
			line += "  (" + s.Status + ")"
		}
		w.printf("%s", line)
	}
	return w.err
}
