package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/daemon"
	"github.com/rewind-project/rewind/internal/store"
)

// newDaemonCommand builds `rewind daemon`, the persistent process
// behind the fsevent trigger. The interval and apt triggers do not
// need a resident process — see internal/daemon's package doc.
func newDaemonCommand() *cobra.Command {
	var (
		configPath string
		storePath  string
	)

	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the persistent daemon that watches for filesystem changes",
		Long: "daemon watches the configured allowlist for filesystem changes and takes a\n" +
			"debounced snapshot on each coalesced burst. It runs until SIGINT or SIGTERM.\n" +
			"The interval trigger is a systemd timer, not this process; see rewind.timer.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDaemon(cmd.Context(), configPath, storePath)
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")

	return cmd
}

func runDaemon(ctx context.Context, configPath, storePath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	st, err := store.Init(storePath)
	if err != nil {
		return fmt.Errorf("daemon: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	return daemon.New(st, cfg, log).Run(ctx)
}
