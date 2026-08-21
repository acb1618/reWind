package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/spf13/cobra"
)

// aptHookPath is where the apt post-invoke hook lives. 99 sorts after
// apt's own built-in config so rewind's hook runs last in a
// transaction, after every package change has actually landed.
const aptHookPath = "/etc/apt/apt.conf.d/99rewind"

// aptHookMarker identifies a hook file as rewind's own, so uninstall
// never removes a file an operator hand-edited or wrote themselves.
const aptHookMarker = "# Managed by rewind — see `rewind hook uninstall`. Do not edit by hand.\n"

// aptHookBody is appended after the marker. `|| true` is belt-and-
// suspenders on top of `rewind snapshot`'s own always-exit-0
// behavior: apt must never be blocked by rewind, even by a stale or
// missing binary.
const aptHookBody = `DPkg::Post-Invoke {"/usr/bin/rewind snapshot --trigger=apt || true";};` + "\n"

// newHookCommand builds `rewind hook install` / `rewind hook
// uninstall`. Neither ever runs implicitly from any other command —
// installing or removing an apt hook is exactly the kind of change
// that must be explicit, never silent.
func newHookCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Install or remove the apt post-invoke hook",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "install",
		Short: "Install the apt hook that snapshots after every package change",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHookInstall(cmd.OutOrStdout(), aptHookPath)
		},
	})
	cmd.AddCommand(&cobra.Command{
		Use:   "uninstall",
		Short: "Remove the apt hook",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHookUninstall(cmd.OutOrStdout(), aptHookPath)
		},
	})
	return cmd
}

func runHookInstall(out io.Writer, path string) error {
	if err := os.WriteFile(path, []byte(aptHookMarker+aptHookBody), 0o644); err != nil { //nolint:gosec // G306: apt.conf.d files are conventionally world-readable; apt itself reads them, and this one carries no secret.
		return fmt.Errorf("hook install: %w", err)
	}
	_, err := fmt.Fprintf(out, "installed %s\n", path)
	return err
}

func runHookUninstall(out io.Writer, path string) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a fixed, documented rewind-owned path, not attacker input.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			_, err := fmt.Fprintf(out, "%s does not exist; nothing to do\n", path)
			return err
		}
		return fmt.Errorf("hook uninstall: %w", err)
	}
	if len(data) < len(aptHookMarker) || string(data[:len(aptHookMarker)]) != aptHookMarker {
		return fmt.Errorf("hook uninstall: %s does not carry rewind's marker; refusing to remove a file rewind may not own", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("hook uninstall: %w", err)
	}
	_, err = fmt.Fprintf(out, "removed %s\n", path)
	return err
}
