package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAcquireWriteLock_HappyPath(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "lock")

	unlock, err := acquireWriteLock(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("acquireWriteLock: %v", err)
	}
	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}

	// A second acquisition after unlock must succeed promptly.
	unlock2, err := acquireWriteLock(context.Background(), lockPath)
	if err != nil {
		t.Fatalf("second acquireWriteLock: %v", err)
	}
	if err := unlock2(); err != nil {
		t.Fatalf("second unlock: %v", err)
	}
}

func TestAcquireWriteLock_TimesOutOnGenuineContention(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "lock")

	// Hold the lock via a raw flock on a second fd, simulating another
	// live writer.
	holder, err := os.OpenFile(lockPath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open lock file: %v", err)
	}
	defer func() { _ = holder.Close() }()
	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("flock holder: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = acquireWriteLock(ctx, lockPath)
	elapsed := time.Since(start)

	if !errors.Is(err, ErrLocked) {
		t.Fatalf("acquireWriteLock() error = %v, want ErrLocked", err)
	}
	if elapsed < 100*time.Millisecond {
		t.Errorf("returned too early (%v) — did not actually wait for contention", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Errorf("returned too late (%v) — timeout was not honoured", elapsed)
	}
}
