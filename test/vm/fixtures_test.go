//go:build integration

package vm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// writeRemoteFile pushes content to remotePath on the guest, replacing
// whatever was there. It stages the content locally first (CopyTo
// streams a local path, not an in-memory buffer) under the file's own
// basename, so the tar it builds extracts back to the same name on
// the other side.
func writeRemoteFile(t *testing.T, ctx context.Context, v *VM, remotePath, content string) {
	t.Helper()
	local := filepath.Join(t.TempDir(), filepath.Base(remotePath))
	if err := os.WriteFile(local, []byte(content), 0o644); err != nil { //nolint:gosec // test fixture, readable is fine
		t.Fatalf("write local fixture %s: %v", local, err)
	}
	if err := v.CopyTo(ctx, local, filepath.Dir(remotePath)); err != nil {
		t.Fatalf("copy fixture to guest %s: %v", remotePath, err)
	}
}
