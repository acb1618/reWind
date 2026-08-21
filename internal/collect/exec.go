package collect

import (
	"context"
	"os/exec"
)

// execFunc runs an external command with an explicit argv — never a
// shell string — and returns its stdout. Production collectors use
// realExec; tests substitute a fixture-backed func so that no unit
// test shells out.
type execFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// lookPathFunc reports where an executable would be found, or an
// error if it isn't on PATH. Production collectors use exec.LookPath;
// tests substitute a stub so Available() doesn't depend on what's
// installed on the machine running the tests.
type lookPathFunc func(file string) (string, error)

// realExec runs name(args...) via os/exec, bound by ctx: canceling ctx
// (including on timeout) kills the subprocess.
func realExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	// G204 is inapplicable by construction: this is the single choke
	// point every collector's subprocess goes through, and it takes an
	// explicit argv. There is no shell, so there is nothing for a
	// variable to be interpolated into.
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: explicit argv, never a shell string — see .claude/rules/collectors.md
	return cmd.Output()
}
