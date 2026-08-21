//go:build integration

package vm

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// newOverlay creates a copy-on-write qcow2 overlay backed by basePath.
// Creating it costs a few KB for the header, not a copy of the base
// image's data, so booting a scenario from a fresh overlay is fast and
// cheap regardless of how many scenarios share one base image within a
// CI job. The caller is responsible for removing the returned path
// once the scenario is done with it — overlays are never reused or
// cached across runs (see .claude/rules/testing.md).
func newOverlay(ctx context.Context, dir, basePath string) (string, error) {
	overlay := filepath.Join(dir, fmt.Sprintf("overlay-%d.qcow2", os.Getpid()))
	cmd := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "-b", basePath, "-F", "qcow2", overlay) //nolint:gosec // G204: explicit argv, never a shell string
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("vm: create overlay from %s: %w: %s", basePath, err, out)
	}
	return overlay, nil
}

func discardOverlay(path string) {
	_ = os.Remove(path)
}
