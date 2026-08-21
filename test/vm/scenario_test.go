//go:build integration

package vm

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var ubuntuVersion = flag.String("ubuntu", envOr("REWIND_VM_UBUNTU", "22.04"),
	"which Ubuntu base image to run scenarios against (22.04 or 24.04)")

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// rewindBinaryPath finds the binary `make build` produces. Scenarios
// deliberately never build it themselves: they test whatever CI (or
// the developer) already built with `make build`, never a copy built
// fresh from inside the test binary, so there is exactly one build
// step for both the unit-test path and the VM-integration path to
// diverge from.
func rewindBinaryPath(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "bin", "rewind"))
	if err != nil {
		t.Fatalf("abs path to rewind binary: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("rewind binary not found at %s — run `make build` first: %v", path, err)
	}
	return path
}

// newScenarioVM boots a fresh copy-on-write overlay of the current
// Ubuntu version's base image (building and caching the base first if
// this is the first scenario in the run to need it) and waits for SSH.
// Cleanup shuts the guest down and discards the overlay unconditionally
// — whether the scenario passed or failed, nothing about a scenario VM
// outlives its test.
func newScenarioVM(t *testing.T) (*VM, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)

	basePath, err := buildBaseImage(ctx, *ubuntuVersion, rewindBinaryPath(t))
	if err != nil {
		t.Fatalf("build/get base image for %s: %v", *ubuntuVersion, err)
	}

	workDir := t.TempDir()
	overlay, err := newOverlay(ctx, workDir, basePath)
	if err != nil {
		t.Fatalf("create overlay: %v", err)
	}
	t.Cleanup(func() { discardOverlay(overlay) })

	signer, pubLine, err := generateSigner()
	if err != nil {
		t.Fatalf("generate ssh signer: %v", err)
	}
	seedISO := filepath.Join(workDir, "seed.iso")
	if err := buildSeedISO(ctx, seedISO, scenarioUserDataTmpl,
		cloudInitParams{Hostname: "rewind-scenario", SSHPublicKey: pubLine}); err != nil {
		t.Fatalf("build seed iso: %v", err)
	}

	sshPort, err := freeTCPPort()
	if err != nil {
		t.Fatalf("find free ssh port: %v", err)
	}
	v, err := boot(ctx, bootOptions{
		overlayPath: overlay,
		seedISO:     seedISO,
		memMB:       1024,
		sshHostPort: sshPort,
		serialLog:   filepath.Join(workDir, "serial.log"),
	})
	if err != nil {
		t.Fatalf("boot scenario vm: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer shutdownCancel()
		if err := v.Shutdown(shutdownCtx, 25*time.Second); err != nil {
			t.Logf("shutdown: %v", err)
		}
	})

	if err := v.WaitForSSH(ctx, signer, 3*time.Minute); err != nil {
		t.Fatalf("scenario vm never came up: %v", err)
	}
	return v, ctx
}
