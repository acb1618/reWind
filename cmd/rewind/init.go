package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/store"
)

// newInitCommand builds `rewind init`.
//
// It is the first thing a stranger runs after installing rewind, and
// the ADR's own bar for that moment is explicit: print exactly what
// will be watched, exactly what will never be stored, and exactly
// where data lives, then wait for a yes before touching disk.
func newInitCommand() *cobra.Command {
	var (
		configPath string
		storePath  string
		yes        bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up rewind's store after a fresh install",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit(cmd.InOrStdin(), cmd.OutOrStdout(), configPath, storePath, yes)
		},
	}

	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "where to create rewind's store")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip the confirmation prompt")

	return cmd
}

func runInit(in io.Reader, out io.Writer, configPath, storePath string, yes bool) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	watch := collect.NewConfigsCollector(cfg.Configs).WatchedPaths()

	w := &errWriter{w: out}
	w.printf("rewind will watch these files and directories for changes:")
	for _, p := range watch {
		w.printf("  %s", p)
	}
	if len(cfg.Configs.AppRoots) == 0 {
		w.printf("")
		w.printf("It also inventories installed packages, running services, listening")
		w.printf("ports, firewall rules, cron jobs, and user and group accounts.")
	}
	w.printf("")
	w.printf("It will never store a password, API key, private key, or other secret")
	w.printf("value that appears in one of those files — only the file's path, size,")
	w.printf("owner, permissions, and which key names it contains. Run")
	w.printf("`rewind doctor --show-redactions` any time to see exactly what a")
	w.printf("snapshot of your current files would and would not record.")
	w.printf("")
	w.printf("All of this data will live at %s, readable only by root.", storePath)
	w.printf("Nothing leaves this machine: rewind makes no network calls, ever.")
	w.printf("")
	if w.err != nil {
		return w.err
	}

	if !yes {
		proceed, err := confirm(in, out, "Set this up now? [y/N] ")
		if err != nil {
			return fmt.Errorf("init: %w", err)
		}
		if !proceed {
			_, err := fmt.Fprintln(out, "Not set up. Nothing was written.")
			return err
		}
	}

	st, err := store.Init(storePath)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	defer func() { _ = st.Close() }()

	_, err = fmt.Fprintf(out, "Store ready at %s. Run `rewind snapshot` to take the first one.\n", storePath)
	return err
}

// confirm asks a yes/no question on out and reads one line of answer
// from in. Anything other than a leading y or Y is treated as no,
// which is the fail-safe direction for a prompt guarding a first
// write to disk.
func confirm(in io.Reader, out io.Writer, prompt string) (bool, error) {
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && err != io.EOF {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}
