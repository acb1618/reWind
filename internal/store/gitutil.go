package store

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// Fixed commit identity, per the ADR: a commit is a pure function of
// its content and time, never of who happened to run the daemon.
const (
	gitIdentityName  = "rewind"
	gitIdentityEmail = "rewind@localhost"
)

func refSnapshots() plumbing.ReferenceName {
	return plumbing.ReferenceName("refs/rewind/snapshots")
}

func refLabel(label string) plumbing.ReferenceName {
	return plumbing.ReferenceName("refs/rewind/labels/" + label)
}

// writeBlob writes content as a git blob and returns its hash. Never
// shells out — this goes through go-git's object storer directly.
func writeBlob(repo *git.Repository, content []byte) (plumbing.Hash, error) {
	obj := repo.Storer.NewEncodedObject()
	obj.SetType(plumbing.BlobObject)
	w, err := obj.Writer()
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: create blob writer: %w", err)
	}
	if _, err := w.Write(content); err != nil {
		_ = w.Close()
		return plumbing.ZeroHash, fmt.Errorf("store: write blob content: %w", err)
	}
	if err := w.Close(); err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: close blob writer: %w", err)
	}
	hash, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: store blob: %w", err)
	}
	return hash, nil
}

// treeEntry is a name/mode/hash triple used to build a tree. Entries
// need not be pre-sorted; writeTree sorts them into git's required
// order (directories compared as if they carried a trailing slash).
type treeEntry struct {
	name string
	mode filemode.FileMode
	hash plumbing.Hash
}

// writeTree writes a git tree object from entries and returns its hash.
func writeTree(repo *git.Repository, entries []treeEntry) (plumbing.Hash, error) {
	objEntries := make([]object.TreeEntry, len(entries))
	for i, e := range entries {
		objEntries[i] = object.TreeEntry{Name: e.name, Mode: e.mode, Hash: e.hash}
	}
	sort.Sort(object.TreeEntrySorter(objEntries))

	tree := object.Tree{Entries: objEntries}
	obj := repo.Storer.NewEncodedObject()
	if err := tree.Encode(obj); err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: encode tree: %w", err)
	}
	hash, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: store tree: %w", err)
	}
	return hash, nil
}

// writeCommit writes a git commit object with the fixed rewind
// identity as both author and committer, and returns its hash. parent
// may be plumbing.ZeroHash for the first snapshot.
func writeCommit(repo *git.Repository, treeHash, parent plumbing.Hash, when time.Time, message string) (plumbing.Hash, error) {
	sig := object.Signature{Name: gitIdentityName, Email: gitIdentityEmail, When: when}
	commit := object.Commit{
		Author:    sig,
		Committer: sig,
		Message:   message,
		TreeHash:  treeHash,
	}
	if parent != plumbing.ZeroHash {
		commit.ParentHashes = []plumbing.Hash{parent}
	}

	obj := repo.Storer.NewEncodedObject()
	if err := commit.Encode(obj); err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: encode commit: %w", err)
	}
	hash, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: store commit: %w", err)
	}
	return hash, nil
}

// readRef returns the current reference named name, or (nil, nil) if
// it does not exist yet.
func readRef(repo *git.Repository, name plumbing.ReferenceName) (*plumbing.Reference, error) {
	ref, err := repo.Storer.Reference(name)
	if err != nil {
		if errors.Is(err, plumbing.ErrReferenceNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: read ref %s: %w", name, err)
	}
	return ref, nil
}

// updateRefCAS compare-and-swaps name from old (nil if it did not
// exist) to newHash. This is defense in depth on top of the store's
// flock, which is what actually serializes writers.
func updateRefCAS(repo *git.Repository, name plumbing.ReferenceName, newHash plumbing.Hash, old *plumbing.Reference) error {
	newRef := plumbing.NewHashReference(name, newHash)
	if err := repo.Storer.CheckAndSetReference(newRef, old); err != nil {
		return fmt.Errorf("store: update ref %s: %w", name, err)
	}
	return nil
}

// readTreeFile reads the content of the file at path within tree.
func readTreeFile(tree *object.Tree, path string) ([]byte, error) {
	f, err := tree.File(path)
	if err != nil {
		return nil, fmt.Errorf("store: read %s from tree: %w", path, err)
	}
	r, err := f.Reader()
	if err != nil {
		return nil, fmt.Errorf("store: open reader for %s: %w", path, err)
	}
	defer func() { _ = r.Close() }()

	content, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("store: read content of %s: %w", path, err)
	}
	return content, nil
}

// maxNestedPathSegments bounds how deep a mirrored content path may
// be. The store validates its input before it gets here, but tree
// building recurses, and a bound that a hostile path cannot exceed is
// cheaper than reasoning about whether one ever could.
const maxNestedPathSegments = 64

// nestedFile is one leaf in a path-mirrored tree: a relative,
// slash-separated path and the blob already written for it.
type nestedFile struct {
	path string
	mode filemode.FileMode
	hash plumbing.Hash
}

// writeNestedTree writes one tree object per directory implied by
// files' paths and returns the root tree's hash, so that a watched
// file is stored at its real path — configs/etc/nginx/nginx.conf —
// rather than under a hash-derived name.
//
// That costs nothing, because git deduplicates by content regardless
// of path, and it buys a great deal: on a box that is already having
// a bad day, `git show <snap>:configs/etc/nginx/nginx.conf` works for
// a human with no rewind binary to hand.
//
// Returns plumbing.ZeroHash for an empty input.
func writeNestedTree(repo *git.Repository, files []nestedFile) (plumbing.Hash, error) {
	if len(files) == 0 {
		return plumbing.ZeroHash, nil
	}

	root := &treeNode{children: map[string]*treeNode{}}
	for _, f := range files {
		segs := strings.Split(f.path, "/")
		if len(segs) == 0 || len(segs) > maxNestedPathSegments {
			return plumbing.ZeroHash, fmt.Errorf("store: content path %q has %d segments, want 1..%d", f.path, len(segs), maxNestedPathSegments)
		}
		node := root
		for _, seg := range segs[:len(segs)-1] {
			if seg == "" || seg == "." || seg == ".." {
				return plumbing.ZeroHash, fmt.Errorf("store: content path %q has an invalid segment %q", f.path, seg)
			}
			child, ok := node.children[seg]
			if !ok {
				child = &treeNode{children: map[string]*treeNode{}}
				node.children[seg] = child
			}
			node = child
		}
		leaf := segs[len(segs)-1]
		if leaf == "" || leaf == "." || leaf == ".." {
			return plumbing.ZeroHash, fmt.Errorf("store: content path %q has an invalid final segment %q", f.path, leaf)
		}
		if _, dup := node.leaves[leaf]; dup {
			return plumbing.ZeroHash, fmt.Errorf("store: duplicate content path %q", f.path)
		}
		if node.leaves == nil {
			node.leaves = map[string]treeEntry{}
		}
		node.leaves[leaf] = treeEntry{name: leaf, mode: f.mode, hash: f.hash}
	}

	return root.write(repo)
}

// treeNode is one directory while a mirrored tree is being built.
type treeNode struct {
	children map[string]*treeNode
	leaves   map[string]treeEntry
}

// write emits this node's subtrees depth-first and then the node
// itself, so every child hash is known before its parent is encoded.
func (n *treeNode) write(repo *git.Repository) (plumbing.Hash, error) {
	entries := make([]treeEntry, 0, len(n.leaves)+len(n.children))
	for _, e := range n.leaves {
		entries = append(entries, e)
	}

	names := make([]string, 0, len(n.children))
	for name := range n.children {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		hash, err := n.children[name].write(repo)
		if err != nil {
			return plumbing.ZeroHash, err
		}
		entries = append(entries, treeEntry{name: name, mode: filemode.Dir, hash: hash})
	}

	// writeTree applies git's own ordering, so the entry order here
	// only has to be deterministic, not correct.
	return writeTree(repo, entries)
}
