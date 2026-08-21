package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/rewind-project/rewind/internal/model"
)

// configsTreeName is the snapshot tree directory holding watched file
// content, mirroring each file's real absolute path beneath it.
const configsTreeName = "configs"

// GetConfigContent returns the stored bytes of one watched file at
// the given snapshot. path is the absolute source path, as recorded
// on the file's item.
//
// The bytes are verified against the stored_sha256 attribute recorded
// for that path in the snapshot's configs facet before they are
// returned. That check is deliberately redundant with go-git's own
// object hashing: the store is a root-write amplifier through the
// revert path, so its content is treated as untrusted on the way back
// out even though we wrote it.
//
// Returns ErrNotFound when the path has no stored content at that
// snapshot — which is the normal case for a file recorded as metadata
// only — and ErrCorrupt when the blob does not match its recorded
// hash.
func (s *Store) GetConfigContent(ctx context.Context, id model.SnapshotID, path string) ([]byte, error) {
	tree, facet, err := s.configsTreeAndFacet(ctx, id)
	if err != nil {
		return nil, err
	}

	wantHash, ok := storedContentHash(facet, path)
	if !ok {
		return nil, fmt.Errorf("%w: no stored content for %q at %s", ErrNotFound, path, id)
	}

	data, err := readTreeFile(tree, configsTreeName+path)
	if err != nil {
		return nil, fmt.Errorf("%w: read content %q at %s: %v", ErrCorrupt, path, id, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != wantHash {
		return nil, fmt.Errorf("%w: content %q at %s hashes to %s, index records %s", ErrCorrupt, path, id, got, wantHash)
	}
	return data, nil
}

// ListConfigContents returns the absolute source paths whose content
// is stored at the given snapshot, sorted.
func (s *Store) ListConfigContents(ctx context.Context, id model.SnapshotID) ([]string, error) {
	_, facet, err := s.configsTreeAndFacet(ctx, id)
	if err != nil {
		return nil, err
	}

	var paths []string
	for _, it := range facet.Items {
		if it.Attrs[model.AttrStorage] != model.StorageContent {
			continue
		}
		if p, ok := strings.CutPrefix(string(it.Key), model.ConfigFileItemPrefix); ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths, nil
}

// configsTreeAndFacet resolves a snapshot's commit tree and its
// configs facet together, since every content read needs both: the
// tree to find the blob and the facet to know what it should hash to.
func (s *Store) configsTreeAndFacet(ctx context.Context, id model.SnapshotID) (*object.Tree, model.Facet, error) {
	snap, err := s.Get(ctx, id)
	if err != nil {
		return nil, model.Facet{}, err
	}
	facet, ok := snap.Facets[model.FacetConfigs]
	if !ok {
		return nil, model.Facet{}, fmt.Errorf("%w: snapshot %s has no configs facet", ErrNotFound, id)
	}

	commit, err := s.repo.CommitObject(plumbing.NewHash(string(id)))
	if err != nil {
		return nil, model.Facet{}, fmt.Errorf("%w: read commit %s: %v", ErrCorrupt, id, err)
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, model.Facet{}, fmt.Errorf("%w: read tree for %s: %v", ErrCorrupt, id, err)
	}
	return tree, facet, nil
}

// storedContentHash returns the digest recorded for path's stored
// bytes, and whether the facet claims to have stored any at all.
func storedContentHash(facet model.Facet, path string) (string, bool) {
	key := model.ItemKey(model.ConfigFileItemPrefix + path)
	for _, it := range facet.Items {
		if it.Key != key {
			continue
		}
		if it.Attrs[model.AttrStorage] != model.StorageContent {
			return "", false
		}
		return it.Attrs[model.AttrStoredSHA256], true
	}
	return "", false
}
