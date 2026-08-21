package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// defaultLockTimeout is how long acquireWriteLock waits for the flock
// before giving up, when the caller's context carries no deadline.
const defaultLockTimeout = 10 * time.Second

const lockPollInterval = 20 * time.Millisecond

// acquireWriteLock takes the store's single-writer flock at lockPath,
// polling with a non-blocking flock attempt rather than a bare blocking
// call so that a timeout (from ctx's deadline, or defaultLockTimeout
// if it has none) can be honoured without any "break the lock"
// mechanism: flock is kernel-held and releases automatically when its
// holder's process dies, so there is nothing to break here — a timeout
// just means this attempt gives up and the caller skips the snapshot.
//
// On success, a best-effort diagnostic line (pid, boot id, acquired-at
// time) is written into the lock file for a human reading it later; it
// has no bearing on correctness.
func acquireWriteLock(ctx context.Context, lockPath string) (unlock func() error, err error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: open lock file: %w", err)
	}

	deadline := time.Now().Add(defaultLockTimeout)
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}

	for {
		flockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if flockErr == nil {
			break
		}
		if !errors.Is(flockErr, unix.EWOULDBLOCK) && !errors.Is(flockErr, unix.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("store: flock: %w", flockErr)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, ErrLocked
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ErrLocked
		case <-time.After(lockPollInterval):
		}
	}

	writeLockDiagnostic(f)

	return func() error {
		unlockErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
		closeErr := f.Close()
		if unlockErr != nil {
			return fmt.Errorf("store: unlock: %w", unlockErr)
		}
		return closeErr
	}, nil
}

func writeLockDiagnostic(f *os.File) {
	line := fmt.Sprintf("pid=%d boot_id=%s acquired_at=%s\n",
		os.Getpid(), diagnosticBootID(), time.Now().UTC().Format(time.RFC3339))
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(line), 0)
}

// diagnosticBootID reads /proc/sys/kernel/random/boot_id for the lock
// file's diagnostic line. It is best-effort and never fails the lock
// acquisition: on a system without that file (non-Linux, in tests) it
// returns "unknown".
func diagnosticBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "unknown"
	}
	s := string(b)
	if n := len(s); n > 0 && s[n-1] == '\n' {
		s = s[:n-1]
	}
	return s
}
