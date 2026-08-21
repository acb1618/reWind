// Command rewind is the CLI entrypoint. It carries no feature logic yet —
// commands are added step by step as the corresponding internal packages
// are implemented.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var version = "dev"

func main() {
	root := &cobra.Command{
		Use:   "rewind",
		Short: "Snapshot server state, explain what changed, revert it safely.",
	}

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the rewind version",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version)
			return err
		},
	})

	root.AddCommand(newInitCommand())
	root.AddCommand(newDoctorCommand())
	root.AddCommand(newDaemonCommand())
	root.AddCommand(newSnapshotCommand())
	root.AddCommand(newMarkCommand())
	root.AddCommand(newWrapCommand())
	root.AddCommand(newHookCommand())
	root.AddCommand(newDiffCommand())
	root.AddCommand(newListCommand())
	root.AddCommand(newShowCommand())
	root.AddCommand(newPruneCommand())
	root.AddCommand(newRevertCommand())
	root.AddCommand(newConfirmCommand())
	root.AddCommand(newRollbackCommand())

	if err := root.Execute(); err != nil {
		var exitErr *wrapExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.code)
		}
		os.Exit(1)
	}
}
