package main

import (
	"context"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

// newMarkCommand builds `rewind mark "<label>"`.
func newMarkCommand() *cobra.Command {
	var (
		configPath string
		storePath  string
	)

	cmd := &cobra.Command{
		Use:   "mark <label>",
		Short: "Take a labelled snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMark(cmd.Context(), cmd.OutOrStdout(), configPath, storePath, args[0])
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")

	return cmd
}

func runMark(ctx context.Context, out io.Writer, configPath, storePath, label string) error {
	if label == "" {
		return fmt.Errorf("mark: label must not be empty")
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	st, err := store.Init(storePath)
	if err != nil {
		return fmt.Errorf("mark: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	id, err := snapshot.Take(ctx, st, cfg, model.TriggerManual, label)
	if err != nil {
		return fmt.Errorf("mark: %w", err)
	}

	_, err = fmt.Fprintln(out, id)
	return err
}
