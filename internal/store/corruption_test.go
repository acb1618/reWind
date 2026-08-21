package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/rewind-project/rewind/internal/model"
)

// looseObjectPath returns the path a loose git object with the given
// hex OID would live at within a bare repo at storeDir. Nothing in
// this store's write path triggers a repack, so every object written
// by Put is predictably at this path.
func looseObjectPath(storeDir, oid string) string {
	return filepath.Join(storeDir, "objects", oid[:2], oid[2:])
}

// truncateLooseObject corrupts a loose git object in place. Loose
// objects are written read-only (matching real git), so the mode is
// relaxed first.
func truncateLooseObject(t *testing.T, path string, size int64) {
	t.Helper()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod loose object: %v", err)
	}
	if err := os.Truncate(path, size); err != nil {
		t.Fatalf("truncate loose object: %v", err)
	}
}

func TestGet_TruncatedFacetBlob(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{
			{Key: "pkg:a", Attrs: model.Attrs{"version": "1"}},
		}),
	}
	id, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	var blobOID string
	if err := s.db.QueryRow(`SELECT blob_oid FROM facet WHERE snapshot_id = ? AND kind = ?`,
		string(id), string(model.FacetPackages)).Scan(&blobOID); err != nil {
		t.Fatalf("query blob_oid: %v", err)
	}

	objPath := looseObjectPath(s.storeDir(), blobOID)
	if _, err := os.Stat(objPath); err != nil {
		t.Fatalf("expected loose object at %s: %v", objPath, err)
	}
	truncateLooseObject(t, objPath, 3)

	_, err = s.Get(ctx, id)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Get() after truncating a facet blob: error = %v, want ErrCorrupt", err)
	}
}

func TestGet_MissingManifestRow(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{}}}),
	}
	id, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	if _, err := s.db.Exec(`DELETE FROM snapshot WHERE id = ?`, string(id)); err != nil {
		t.Fatalf("delete snapshot row: %v", err)
	}

	_, err = s.Get(ctx, id)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() after deleting the snapshot row: error = %v, want ErrNotFound", err)
	}
}

func TestGet_CorruptManifestObject(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	facets := map[model.FacetKind]model.Facet{
		model.FacetPackages: mustFacet(t, model.FacetPackages, []model.Item{{Key: "pkg:a", Attrs: model.Attrs{}}}),
	}
	id, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", facets))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	commit, err := s.repo.CommitObject(plumbing.NewHash(string(id)))
	if err != nil {
		t.Fatalf("CommitObject: %v", err)
	}
	tree, err := commit.Tree()
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}
	entry, err := tree.FindEntry("manifest.json")
	if err != nil {
		t.Fatalf("FindEntry(manifest.json): %v", err)
	}

	objPath := looseObjectPath(s.storeDir(), entry.Hash.String())
	if _, err := os.Stat(objPath); err != nil {
		t.Fatalf("expected loose object at %s: %v", objPath, err)
	}
	truncateLooseObject(t, objPath, 2)

	_, err = s.Get(ctx, id)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Get() after corrupting the manifest object: error = %v, want ErrCorrupt", err)
	}
}

// --- stale lock: a lock file left behind by a dead process must not
// block a new writer, since flock is kernel-held and releases
// automatically on process death. Proven with a real subprocess that
// is killed while holding the lock, using the standard
// GO_WANT_HELPER_PROCESS re-exec pattern.

func TestAcquireWriteLock_DeadHolderDoesNotBlock(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "lock")

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess_HoldLock$", "-test.v")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "HELPER_LOCK_PATH="+lockPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}

	scanner := bufio.NewScanner(stdout)
	held := false
	for scanner.Scan() {
		if scanner.Text() == "LOCKED" {
			held = true
			break
		}
	}
	if !held {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper process never reported holding the lock (scan err: %v)", scanner.Err())
	}

	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill helper process: %v", err)
	}
	_ = cmd.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	unlock, err := acquireWriteLock(ctx, lockPath)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("acquireWriteLock after helper death: %v (waited %v)", err, elapsed)
	}
	if err := unlock(); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if elapsed > time.Second {
		t.Errorf("acquireWriteLock took %v after the holder died, want prompt", elapsed)
	}
}

// TestHelperProcess_HoldLock is not a real test: it only does anything
// when GO_WANT_HELPER_PROCESS=1, in which case it is the subprocess
// spawned by TestAcquireWriteLock_DeadHolderDoesNotBlock. It opens and
// flocks HELPER_LOCK_PATH, announces success on stdout, then blocks
// forever so the parent test can kill it out from under the lock.
func TestHelperProcess_HoldLock(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		t.Skip("not invoked as a helper process")
	}

	lockPath := os.Getenv("HELPER_LOCK_PATH")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper: open lock file:", err)
		os.Exit(2)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		fmt.Fprintln(os.Stderr, "helper: flock:", err)
		os.Exit(3)
	}

	fmt.Println("LOCKED")
	select {}
}
