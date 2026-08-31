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

// scenarioLifetime bounds an ordinary scenario end to end: the guest
// process, every command run against it, and the setup that built it.
// Ten minutes is generous for a scenario that finishes in thirty
// seconds and short enough that a wedged one cannot hold a CI job.
const scenarioLifetime = 10 * time.Minute

// scenarioSetupBudget bounds only the setup steps — fetching or
// building the base image, cutting the overlay, building the seed ISO,
// waiting for the guest's first SSH. These are bounded separately from
// the guest's own lifetime because a soak legitimately wants a guest
// that lives for a day, and never wants a base-image build that hangs
// for one.
const scenarioSetupBudget = 10 * time.Minute

// newScenarioVM boots a scenario guest with the ordinary
// ten-minute lifetime. See newScenarioVMFor.
func newScenarioVM(t *testing.T) (*VM, context.Context) {
	t.Helper()
	return newScenarioVMFor(t, scenarioLifetime)
}

// newScenarioVMFor boots a fresh copy-on-write overlay of the current
// Ubuntu version's base image (building and caching the base first if
// this is the first scenario in the run to need it) and waits for SSH.
// Cleanup shuts the guest down and discards the overlay unconditionally
// — whether the scenario passed or failed, nothing about a scenario VM
// outlives its test.
//
// lifetime bounds the returned context, and that context is also QEMU's
// own — `boot` starts the guest with `exec.CommandContext`, so when it
// expires the kernel gets a SIGKILL, not a shutdown. A caller that runs
// longer than the lifetime it asked for therefore does not merely see
// its commands fail: its guest is already gone, and the first symptom
// is an EOF from SSH that reads exactly like the box having died on its
// own. Any test measured in hours must ask for a lifetime that covers
// the whole run — passing a long-lived context to `v.Run` while the
// guest was booted under a short one buys nothing.
func newScenarioVMFor(t *testing.T, lifetime time.Duration) (*VM, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	t.Cleanup(cancel)

	setupCtx, setupCancel := context.WithTimeout(ctx, scenarioSetupBudget)
	defer setupCancel()

	basePath, err := buildBaseImage(setupCtx, *ubuntuVersion, rewindBinaryPath(t))
	if err != nil {
		t.Fatalf("build/get base image for %s: %v", *ubuntuVersion, err)
	}

	workDir := t.TempDir()
	overlay, err := newOverlay(setupCtx, workDir, basePath)
	if err != nil {
		t.Fatalf("create overlay: %v", err)
	}
	t.Cleanup(func() { discardOverlay(overlay) })

	signer, pubLine, err := generateSigner()
	if err != nil {
		t.Fatalf("generate ssh signer: %v", err)
	}
	seedISO := filepath.Join(workDir, "seed.iso")
	if err := buildSeedISO(setupCtx, seedISO, scenarioUserDataTmpl,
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

	if err := v.WaitForSSH(setupCtx, signer, 3*time.Minute); err != nil {
		t.Fatalf("scenario vm never came up: %v", err)
	}
	return v, ctx
}
