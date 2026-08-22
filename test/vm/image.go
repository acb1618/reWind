//go:build integration

package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ubuntuImage names the upstream cloud image for one Ubuntu release
// this harness boots.
type ubuntuImage struct {
	fileName string
	baseURL  string
}

var ubuntuImages = map[string]ubuntuImage{
	"22.04": {fileName: "jammy-server-cloudimg-amd64.img", baseURL: "https://cloud-images.ubuntu.com/jammy/current/"},
	"24.04": {fileName: "noble-server-cloudimg-amd64.img", baseURL: "https://cloud-images.ubuntu.com/noble/current/"},
}

// cacheDir is where downloaded cloud images and built base qcow2s are
// kept, overridable so CI can point it at an actions/cache-restored
// path.
func cacheDir() string {
	if d := os.Getenv("REWIND_VM_CACHE_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "rewind-vm-cache")
	}
	return filepath.Join(home, ".cache", "rewind-vm")
}

// downloadCloudImage fetches and checksum-verifies the upstream Ubuntu
// cloud image for version, caching it so repeated scenarios and
// repeated CI runs never re-download it. This is the one place this
// package touches the network on purpose, and — matching the shipped
// binary's own posture toward untrusted input — it verifies what it
// downloaded against the upstream SHA256SUMS rather than trusting it.
func downloadCloudImage(ctx context.Context, version string) (string, error) {
	img, ok := ubuntuImages[version]
	if !ok {
		return "", fmt.Errorf("vm: unknown ubuntu version %q", version)
	}
	dir := filepath.Join(cacheDir(), "cloud-images")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("vm: create cache dir: %w", err)
	}
	dest := filepath.Join(dir, img.fileName)

	sums, err := fetchText(ctx, img.baseURL+"SHA256SUMS")
	if err != nil {
		return "", fmt.Errorf("vm: fetch checksums for %s: %w", version, err)
	}
	wantSum, err := findSHA256(sums, img.fileName)
	if err != nil {
		return "", fmt.Errorf("vm: %w", err)
	}

	if sum, err := sha256File(dest); err == nil && sum == wantSum {
		return dest, nil
	}

	if err := downloadFile(ctx, img.baseURL+img.fileName, dest); err != nil {
		return "", fmt.Errorf("vm: download %s: %w", img.fileName, err)
	}
	sum, err := sha256File(dest)
	if err != nil {
		return "", fmt.Errorf("vm: checksum downloaded image: %w", err)
	}
	if sum != wantSum {
		_ = os.Remove(dest)
		return "", fmt.Errorf("vm: %s checksum mismatch: got %s, want %s", img.fileName, sum, wantSum)
	}
	return dest, nil
}

func fetchText(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func downloadFile(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp) //nolint:gosec // G304: dest is this harness's own cache path, never external input
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func findSHA256(sumsFile, fileName string) (string, error) {
	for _, line := range strings.Split(sumsFile, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == fileName {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("no checksum found for %s", fileName)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is this harness's own cache path, never external input
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// systemdUnitsDir and repoRootFromPackage are relative to this
// package's own directory, which is also `go test`'s working
// directory — there is no repo-root discovery needed beyond that.
const systemdUnitsDir = "../../packaging/systemd"

// baseImageCacheKey names one built base image's cache entry. It
// changes whenever anything that goes into provisioning changes — the
// systemd units, the cloud-init template, or the rewind binary itself
// — so a stale cached base can never silently serve an out-of-date
// scenario.
func baseImageCacheKey(version, rewindBinaryPath string) (string, error) {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "version=%s\n", version) // hash.Hash's Write never fails
	if _, err := hashFile(h, rewindBinaryPath); err != nil {
		return "", fmt.Errorf("hash rewind binary: %w", err)
	}
	units, err := filepath.Glob(filepath.Join(systemdUnitsDir, "*"))
	if err != nil {
		return "", err
	}
	sort.Strings(units)
	for _, u := range units {
		if _, err := hashFile(h, u); err != nil {
			return "", fmt.Errorf("hash %s: %w", u, err)
		}
	}
	_, _ = fmt.Fprint(h, baseUserDataTmpl) // hash.Hash's Write never fails
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

func hashFile(h io.Writer, path string) (int64, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is a systemd unit or the built rewind binary from this checkout, never external input
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	return io.Copy(h, f)
}

// buildBaseImage returns a cached, already-provisioned base qcow2 for
// version, building one first if the current rewind binary/systemd
// units/cloud-init template don't match what's cached.
//
// Provisioning boots a working copy of the pristine cloud image,
// lets cloud-init install the packages every scenario needs (nginx,
// redis-server, cron, ufw) and create the SSH-keyed operator account,
// then pushes the just-built rewind binary and the packaging/systemd
// unit files over SSH before shutting the guest down cleanly — never
// killed, so the flattened qcow2 this returns is left in a consistent
// state. This happens once per distinct input set, not once per
// scenario: every scenario boots a cheap copy-on-write overlay on top
// of whatever this function returns (see overlay.go).
func buildBaseImage(ctx context.Context, version, rewindBinaryPath string) (string, error) {
	key, err := baseImageCacheKey(version, rewindBinaryPath)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cacheDir(), "base-images")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("vm: create base-images cache dir: %w", err)
	}
	basePath := filepath.Join(dir, fmt.Sprintf("base-%s-%s.qcow2", version, key))
	if _, err := os.Stat(basePath); err == nil {
		return basePath, nil
	}

	cloudImg, err := downloadCloudImage(ctx, version)
	if err != nil {
		return "", err
	}

	work, err := os.MkdirTemp("", "rewind-baseimg-")
	if err != nil {
		return "", fmt.Errorf("vm: tempdir: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	working := filepath.Join(work, "working.qcow2")
	createCmd := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", //nolint:gosec // G204: explicit argv, never a shell string
		"-b", cloudImg, "-F", "qcow2", working)
	if out, err := createCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("vm: create working overlay: %w: %s", err, out)
	}
	resizeCmd := exec.CommandContext(ctx, "qemu-img", "resize", working, "8G") //nolint:gosec // G204: explicit argv, never a shell string
	if out, err := resizeCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("vm: resize working image: %w: %s", err, out)
	}

	signer, pubLine, err := generateSigner()
	if err != nil {
		return "", err
	}
	seedISO := filepath.Join(work, "seed.iso")
	if err := buildSeedISO(ctx, seedISO, baseUserDataTmpl, cloudInitParams{Hostname: "rewind-base", SSHPublicKey: pubLine}); err != nil {
		return "", err
	}

	sshPort, err := freeTCPPort()
	if err != nil {
		return "", err
	}
	v, err := boot(ctx, bootOptions{
		overlayPath: working,
		seedISO:     seedISO,
		memMB:       2048,
		sshHostPort: sshPort,
		serialLog:   filepath.Join(work, "serial.log"),
	})
	if err != nil {
		return "", err
	}
	shutdownCleanly := false
	defer func() {
		if !shutdownCleanly {
			_ = v.cmd.Process.Kill()
			_ = v.cmd.Wait()
		}
	}()

	if err := v.WaitForSSH(ctx, signer, 5*time.Minute); err != nil {
		return "", fmt.Errorf("vm: base image %s never came up: %w", version, err)
	}
	// SSH answers as soon as cloud-init's network stage has authorized
	// the key, which is well before its cloud-final stage has finished
	// installing the packages: block. Provisioning over SSH before
	// cloud-init is done is a race, not a guarantee — it wins often
	// enough locally to hide the bug and loses often enough in CI to
	// leave nginx (or any other package) missing from the base image.
	if err := waitForCloudInit(ctx, v); err != nil {
		return "", fmt.Errorf("vm: cloud-init on base image %s: %w", version, err)
	}
	if err := provisionBase(ctx, v, rewindBinaryPath); err != nil {
		return "", fmt.Errorf("vm: provision base image %s: %w", version, err)
	}
	if err := v.Shutdown(ctx, 2*time.Minute); err != nil {
		return "", err
	}
	shutdownCleanly = true

	convertCmd := exec.CommandContext(ctx, "qemu-img", "convert", "-O", "qcow2", working, basePath) //nolint:gosec // G204: explicit argv, never a shell string
	if out, err := convertCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("vm: flatten base image: %w: %s", err, out)
	}
	return basePath, nil
}

// waitForCloudInit blocks until cloud-init's package installs and
// runcmd have finished, so provisioning never races the packages:
// block in user-data.base.yaml.tmpl. `cloud-init status --wait`
// blocks until cloud-init reaches a terminal state and exits non-zero
// if that state is an error, which is exactly the failure this must
// not paper over: a base image built on top of a cloud-init error is
// not a base image any scenario should trust.
func waitForCloudInit(ctx context.Context, v *VM) error {
	if _, stderr, err := v.Run(ctx, "sudo cloud-init status --wait"); err != nil {
		return fmt.Errorf("cloud-init did not finish cleanly: %w: %s", err, stderr)
	}
	return nil
}

// provisionBase pushes the rewind binary and systemd units onto an
// already-booted, cloud-init-seeded guest.
func provisionBase(ctx context.Context, v *VM, rewindBinaryPath string) error {
	if err := v.CopyTo(ctx, rewindBinaryPath, "/tmp/rewind-provision"); err != nil {
		return fmt.Errorf("copy rewind binary: %w", err)
	}
	installCmd := "sudo install -m 0755 /tmp/rewind-provision/" + filepath.Base(rewindBinaryPath) + " /usr/bin/rewind"
	if _, stderr, err := v.Run(ctx, installCmd); err != nil {
		return fmt.Errorf("install rewind binary: %w: %s", err, stderr)
	}

	if err := v.CopyTo(ctx, systemdUnitsDir, "/tmp/rewind-provision"); err != nil {
		return fmt.Errorf("copy systemd units: %w", err)
	}
	unitsCmd := "sudo cp /tmp/rewind-provision/systemd/*.service /tmp/rewind-provision/systemd/*.timer " +
		"/etc/systemd/system/ && sudo systemctl daemon-reload"
	if _, stderr, err := v.Run(ctx, unitsCmd); err != nil {
		return fmt.Errorf("install systemd units: %w: %s", err, stderr)
	}
	if _, stderr, err := v.Run(ctx, "sudo mkdir -p /etc/rewind && sudo rm -rf /tmp/rewind-provision"); err != nil {
		return fmt.Errorf("finish provisioning: %w: %s", err, stderr)
	}
	return nil
}
