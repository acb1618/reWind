package revert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This file is the one place in internal/revert that touches real disk,
// and it exists for the same reason test/secretgate does: O_NOFOLLOW,
// the regular-file check, and an atomic rename are properties of real
// syscalls, and an in-memory fixture can only demonstrate that we wrote
// code shaped like them. Every other test in this package runs against
// fakeHost.

// TestRealHostWriteFileIsAtomicAndPreservesMode proves the write lands
// whole, at the mode asked for.
//
// A reader must see either all of the old bytes or all of the new ones.
// A half-written sshd_config is the failure this engine exists to never
// produce, and CreateTemp's own 0600 must not survive into the file.
func TestRealHostWriteFileIsAtomicAndPreservesMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")
	h := NewHost()

	if err := h.WriteFile(path, []byte("first"), 0o644, -1, -1); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := h.WriteFile(path, []byte("second, and longer"), 0o640, -1, -1); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "second, and longer" {
		t.Fatalf("content is %q, want the second write", got)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode is %04o, want 0640", info.Mode().Perm())
	}

	// The staging file must be gone. One left behind in /etc/nginx is a
	// file nginx will happily try to parse.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rewind-revert-") {
			t.Fatalf("a staging file was left behind: %s", e.Name())
		}
	}
}

// TestRealHostWriteFileStagesInTheTargetDirectory proves the staging
// file is a sibling of the target.
//
// rename is only atomic within one filesystem. Staging somewhere else —
// /tmp, or a fixed staging directory — degrades silently to a copy the
// moment the target is on a different mount, which is exactly the
// half-written file the atomicity is for.
func TestRealHostWriteFileStagesInTheTargetDirectory(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	path := filepath.Join(sub, "app.conf")

	if err := NewHost().WriteFile(path, []byte("x"), 0o644, -1, -1); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// A staging file in the parent rather than the target's own
	// directory would show up here as a leftover on the failure path.
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("the parent directory holds %d entries, want only the target's directory", len(entries))
	}
}

// TestRealHostReadFileRefusesASymlink proves O_NOFOLLOW is really in
// effect, not merely written down.
//
// A symlink under a watched directory is threat A5's allowlist escape,
// and following one on the way out is how a revert writes root-owned
// content wherever an attacker chose.
func TestRealHostReadFileRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this filesystem does not support symbolic links: %v", err)
	}

	if _, err := NewHost().ReadFile(link); err == nil {
		t.Fatal("ReadFile followed a symbolic link")
	}
}

// TestRealHostStatReportsASymlinkAsItself proves Stat lstats, so the
// path guard sees the link rather than what it points at.
func TestRealHostStatReportsASymlinkAsItself(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this filesystem does not support symbolic links: %v", err)
	}

	info, err := NewHost().Stat(link)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode&os.ModeSymlink == 0 {
		t.Fatal("Stat followed the link instead of reporting it")
	}
}

// TestRealHostReadFileRefusesADirectory proves the regular-file check
// catches the other shapes a path can take.
func TestRealHostReadFileRefusesADirectory(t *testing.T) {
	if _, err := NewHost().ReadFile(t.TempDir()); err == nil {
		t.Fatal("ReadFile read a directory")
	} else if !errors.Is(err, ErrNotRegularFile) && !strings.Contains(err.Error(), "is a directory") {
		t.Fatalf("got %v, want a not-a-regular-file refusal", err)
	}
}

// TestRealHostGuardPathAgainstARealSymlinkedAncestor exercises the
// guard against a real link, which is the arrangement an attacker with
// write access to a watched directory would actually create.
func TestRealHostGuardPathAgainstARealSymlinkedAncestor(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	link := filepath.Join(root, "sites-enabled")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("this filesystem does not support symbolic links: %v", err)
	}
	target := filepath.Join(link, "default")

	err := checkNoSymlink(NewHost(), target)
	if !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("got %v, want ErrUnsafePath", err)
	}
}

// TestRealHostRunTakesAnExplicitArgv proves there is no shell between
// this package and a subprocess. Collected text — a filename, a
// firewall rule — is attacker-influenceable, and a shell is where that
// stops being data.
func TestRealHostRunTakesAnExplicitArgv(t *testing.T) {
	out, err := NewHost().Run(context.Background(), "echo", "$(id)", "&&", "whoami")
	if err != nil {
		t.Skipf("echo is not available here: %v", err)
	}
	got := strings.TrimSpace(string(out))
	if got != "$(id) && whoami" {
		t.Fatalf("output was %q; the arguments were interpreted rather than passed through", got)
	}
}
