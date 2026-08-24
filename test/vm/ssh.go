//go:build integration

package vm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// guestUser is the account cloud-init creates on every base image,
// with passwordless sudo — see cloudinit/user-data.base.yaml.tmpl.
const guestUser = "rewind"

// generateSigner creates a fresh ed25519 keypair for one harness run.
// A new key per run (rather than a fixture checked into the repo)
// means a leaked base image never carries a credential that matters.
func generateSigner() (ssh.Signer, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("vm: generate ssh key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("vm: build ssh signer: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", fmt.Errorf("vm: build ssh public key: %w", err)
	}
	authorizedKey := ssh.MarshalAuthorizedKey(sshPub)
	return signer, strings.TrimSpace(string(authorizedKey)), nil
}

// keepAliveInterval is how often an otherwise idle connection is
// probed. Neither side of this link keeps an idle TCP flow alive on
// its own: OpenSSH's server defaults to ClientAliveInterval 0, the Go
// client sends nothing unprompted, and both QEMU's usermode network
// stack and the guest's own conntrack reap an idle flow well inside
// the gaps this harness leaves between commands — the 24h soak sleeps
// twenty minutes between touches. The reaped connection then surfaces
// as an EOF when the *next* session is opened, which reads like the
// guest died rather than like nobody said anything for a while.
const keepAliveInterval = 30 * time.Second

type sshClient struct {
	client    *ssh.Client
	done      chan struct{}
	closeOnce sync.Once
}

// dialSSH retries against addr until the guest accepts a connection
// and completes the handshake, or timeout elapses. HostKeyCallback is
// deliberately InsecureIgnoreHostKey: every guest this harness talks to
// is a throwaway VM with a freshly generated host key and no prior
// trust relationship — this is never appropriate against a real host.
func dialSSH(ctx context.Context, addr string, signer ssh.Signer, timeout time.Duration) (*sshClient, error) {
	config := &ssh.ClientConfig{
		User:            guestUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // ephemeral, self-generated-hostkey test VM only
		Timeout:         5 * time.Second,
	}

	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(time.Second)
			continue
		}
		sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
		if err != nil {
			_ = conn.Close()
			lastErr = err
			time.Sleep(time.Second)
			continue
		}
		c := &sshClient{client: ssh.NewClient(sshConn, chans, reqs), done: make(chan struct{})}
		go c.keepAlive()
		return c, nil
	}
	return nil, fmt.Errorf("vm: dial ssh %s: timed out after %s (last error: %w)", addr, timeout, lastErr)
}

// keepAlive probes the connection until it is closed or the probe
// fails. A failed probe means the connection is already gone, and
// there is nothing useful to do about it here — the caller that next
// tries to use it gets a real error describing its own operation,
// which is far more legible than one raised from a background loop.
func (c *sshClient) keepAlive() {
	ticker := time.NewTicker(keepAliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			if _, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				return
			}
		}
	}
}

func (c *sshClient) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	c.closeOnce.Do(func() { close(c.done) })
	return c.client.Close()
}

// run executes cmd on the guest through a login shell and returns its
// stdout and stderr separately, plus any non-zero exit from the remote
// command. It is the only place this package builds a command string
// handed to a shell — unlike internal/'s own no-shell-strings rule
// (which governs the shipped binary's own subprocess calls), an SSH
// exec request is inherently one command string interpreted by the
// remote shell; there is no argv-based alternative in the protocol.
func (c *sshClient) run(ctx context.Context, cmd string) (stdout, stderr string, err error) {
	session, err := c.client.NewSession()
	if err != nil {
		return "", "", fmt.Errorf("vm: new ssh session: %w", err)
	}
	defer func() { _ = session.Close() }()

	var outBuf, errBuf bytes.Buffer
	session.Stdout = &outBuf
	session.Stderr = &errBuf

	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return outBuf.String(), errBuf.String(), ctx.Err()
	case runErr := <-done:
		return outBuf.String(), errBuf.String(), runErr
	}
}

// copyTo streams localPath (a file or directory) into remoteDir on the
// guest, via tar piped over an SSH exec channel. Tar-over-SSH is used
// instead of hand-rolling the recursive SCP wire protocol: it is
// simpler to get right for a whole directory tree (S8 pulls back a
// full store), and tar ships on every stock Ubuntu image this harness
// boots, so it adds no new guest-side dependency.
func (c *sshClient) copyTo(ctx context.Context, localPath, remoteDir string) error {
	session, err := c.client.NewSession()
	if err != nil {
		return fmt.Errorf("vm: copyTo: new session: %w", err)
	}
	defer func() { _ = session.Close() }()

	stdin, err := session.StdinPipe()
	if err != nil {
		return fmt.Errorf("vm: copyTo: stdin pipe: %w", err)
	}
	var errBuf bytes.Buffer
	session.Stderr = &errBuf

	remoteCmd := fmt.Sprintf("sudo mkdir -p %s && sudo tar -C %s -xf -", shellQuote(remoteDir), shellQuote(remoteDir))
	if err := session.Start(remoteCmd); err != nil {
		return fmt.Errorf("vm: copyTo: start remote tar: %w", err)
	}

	localDir := filepath.Dir(localPath)
	base := filepath.Base(localPath)
	tarCmd := exec.CommandContext(ctx, "tar", "-C", localDir, "-cf", "-", base) //nolint:gosec // G204: explicit argv, never a shell string
	tarCmd.Stdout = stdin
	if err := tarCmd.Run(); err != nil {
		return fmt.Errorf("vm: copyTo: local tar: %w", err)
	}
	if err := stdin.Close(); err != nil {
		return fmt.Errorf("vm: copyTo: close stdin: %w", err)
	}
	if err := session.Wait(); err != nil {
		return fmt.Errorf("vm: copyTo: remote tar: %w: %s", err, errBuf.String())
	}
	return nil
}

// copyFrom is copyTo's inverse: it streams remotePath (a file or
// directory) on the guest into localDir, via tar over the same kind of
// piped SSH exec channel.
func (c *sshClient) copyFrom(ctx context.Context, remotePath, localDir string) error {
	session, err := c.client.NewSession()
	if err != nil {
		return fmt.Errorf("vm: copyFrom: new session: %w", err)
	}
	defer func() { _ = session.Close() }()

	stdout, err := session.StdoutPipe()
	if err != nil {
		return fmt.Errorf("vm: copyFrom: stdout pipe: %w", err)
	}
	var errBuf bytes.Buffer
	session.Stderr = &errBuf

	remoteDir := filepath.Dir(remotePath)
	base := filepath.Base(remotePath)
	remoteCmd := fmt.Sprintf("sudo tar -C %s -cf - %s", shellQuote(remoteDir), shellQuote(base))
	if err := session.Start(remoteCmd); err != nil {
		return fmt.Errorf("vm: copyFrom: start remote tar: %w", err)
	}

	tarCmd := exec.CommandContext(ctx, "tar", "-C", localDir, "-xf", "-") //nolint:gosec // G204: explicit argv, never a shell string
	tarCmd.Stdin = stdout
	if err := tarCmd.Run(); err != nil {
		return fmt.Errorf("vm: copyFrom: local tar: %w", err)
	}
	if err := session.Wait(); err != nil {
		return fmt.Errorf("vm: copyFrom: remote tar: %w: %s", err, errBuf.String())
	}
	return nil
}

// shellQuote wraps s in single quotes for safe embedding in the one
// remote command string an SSH exec request carries. Every caller in
// this package passes harness-controlled paths (temp directories,
// /var/lib/rewind, fixture content this test wrote itself), never
// attacker- or guest-controlled input, but quoting correctly costs
// nothing and removes the question.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
