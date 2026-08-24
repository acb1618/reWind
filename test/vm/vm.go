//go:build integration

package vm

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// VM is a running QEMU guest, reachable over a host-forwarded SSH port
// via usermode (SLIRP) networking.
type VM struct {
	cmd       *exec.Cmd
	overlay   string
	sshPort   int
	serialLog string
	ssh       *sshClient
	signer    ssh.Signer
}

type bootOptions struct {
	overlayPath string
	seedISO     string
	memMB       int
	sshHostPort int
	serialLog   string
}

// boot starts qemu-system-x86_64 against overlayPath (a qcow2 overlay
// backed by a pre-provisioned base image) with seedISO as the
// cloud-init NoCloud datasource, and returns as soon as the process
// has started — it does not wait for the guest OS itself; call
// WaitForSSH for that. KVM acceleration is required, not optional:
// this harness only runs where /dev/kvm exists (asserted explicitly in
// CI before any scenario runs), since TCG emulation is too slow to
// finish ten scenarios in a CI job's time budget.
func boot(ctx context.Context, opts bootOptions) (*VM, error) {
	args := []string{
		"-machine", "accel=kvm",
		"-cpu", "host",
		"-m", strconv.Itoa(opts.memMB),
		"-smp", "2",
		"-nographic",
		"-display", "none",
		"-drive", fmt.Sprintf("file=%s,if=virtio,format=qcow2", opts.overlayPath),
		"-drive", fmt.Sprintf("file=%s,if=virtio,format=raw", opts.seedISO),
		"-netdev", fmt.Sprintf("user,id=n0,hostfwd=tcp::%d-:22", opts.sshHostPort),
		"-device", "virtio-net-pci,netdev=n0",
		"-serial", "file:" + opts.serialLog,
	}
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...) //nolint:gosec // G204: explicit argv, never a shell string
	// QEMU's own stderr/stdout is only useful once a scenario has
	// already failed; -v surfaces it via the test's own log.
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("vm: start qemu: %w", err)
	}
	return &VM{cmd: cmd, overlay: opts.overlayPath, sshPort: opts.sshHostPort, serialLog: opts.serialLog}, nil
}

// WaitForSSH blocks until the guest accepts an SSH connection signed
// by signer, or timeout elapses.
func (v *VM) WaitForSSH(ctx context.Context, signer ssh.Signer, timeout time.Duration) error {
	c, err := dialSSH(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(v.sshPort)), signer, timeout)
	if err != nil {
		return err
	}
	v.ssh = c
	v.signer = signer
	return nil
}

// Reconnect drops the cached SSH connection and dials a fresh one,
// reusing the signer the guest was provisioned with. Keepalives (see
// ssh.go) stop an idle connection from being reaped, but a scenario
// that deliberately reprograms the guest's own firewall — and a soak
// measured in wall-clock days, where one dropped TCP flow is a harness
// event rather than a product failure — still needs a way to rebuild
// the control channel instead of reporting the first EOF as the box
// being gone.
func (v *VM) Reconnect(ctx context.Context, timeout time.Duration) error {
	if v.ssh != nil {
		_ = v.ssh.Close()
		v.ssh = nil
	}
	return v.WaitForSSH(ctx, v.signer, timeout)
}

// Run executes cmd on the guest and returns its stdout/stderr
// separately, plus any non-zero exit from cmd itself.
func (v *VM) Run(ctx context.Context, cmd string) (stdout, stderr string, err error) {
	return v.ssh.run(ctx, cmd)
}

// RunRewind runs `sudo /usr/bin/rewind <args...>` on the guest, each
// argument individually quoted rather than joined and re-split by the
// remote shell.
func (v *VM) RunRewind(ctx context.Context, args ...string) (stdout, stderr string, err error) {
	cmd := "sudo /usr/bin/rewind"
	for _, a := range args {
		cmd += " " + shellQuote(a)
	}
	return v.ssh.run(ctx, cmd)
}

// CopyTo streams localPath (a file or directory) into remoteDir on the
// guest.
func (v *VM) CopyTo(ctx context.Context, localPath, remoteDir string) error {
	return v.ssh.copyTo(ctx, localPath, remoteDir)
}

// CopyFrom streams remotePath (a file or directory) on the guest into
// localDir.
func (v *VM) CopyFrom(ctx context.Context, remotePath, localDir string) error {
	return v.ssh.copyFrom(ctx, remotePath, localDir)
}

// Reachable re-dials SSH as a fresh, point-in-time liveness check,
// deliberately independent of any cached session — every scenario's
// "still reachable" assertion goes through this rather than reusing a
// connection that might have been established before the mutation
// under test, which would prove nothing about the box's current state.
func (v *VM) Reachable(ctx context.Context, timeout time.Duration) bool {
	c, err := dialSSH(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(v.sshPort)), v.signer, timeout)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Shutdown gracefully powers off the guest, falling back to killing
// the QEMU process if it does not exit within timeout so a hung guest
// never hangs a CI job.
func (v *VM) Shutdown(ctx context.Context, timeout time.Duration) error {
	if v.ssh != nil {
		_, _, _ = v.ssh.run(ctx, "sudo poweroff")
		_ = v.ssh.Close()
	}
	done := make(chan error, 1)
	go func() { done <- v.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		_ = v.cmd.Process.Kill()
		<-done
		return fmt.Errorf("vm: guest did not shut down within %s, killed", timeout)
	}
}

// freeTCPPort asks the OS for an unused TCP port by binding to :0 and
// immediately releasing it — good enough for a hostfwd target that
// only needs to be free at the moment QEMU starts, a moment later.
func freeTCPPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("vm: find a free port: %w", err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port, nil
}
