package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"

	"github.com/rewind-project/rewind/internal/model"
)

// Put content-addresses and writes a full snapshot: git objects first,
// then the ref update that publishes it, then the SQLite index row
// last. Nothing partial is ever readable — a crash before the ref
// update leaves only unreferenced git objects; a crash after it but
// before the index row is the benign direction, fixable by a future
// doctor --reindex.
func (s *Store) Put(ctx context.Context, snap model.Snapshot) (model.SnapshotID, error) {
	if err := model.ValidateSnapshot(snap); err != nil {
		return "", fmt.Errorf("store: put: %w", err)
	}

	unlock, err := acquireWriteLock(ctx, s.lockPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = unlock() }()

	prevRef, err := readRef(s.repo, refSnapshots())
	if err != nil {
		return "", err
	}
	var parentHash plumbing.Hash
	if prevRef != nil {
		parentHash = prevRef.Hash()
	}

	// Objects first: canonicalize each facet's items, write blobs, and
	// the manifest that ties their digests together.
	facetEntries := make([]treeEntry, 0, len(snap.Facets))
	manifestFacets := make(map[model.FacetKind]model.ManifestFacet, len(snap.Facets))
	blobHashes := make(map[model.FacetKind]plumbing.Hash, len(snap.Facets))
	for kind, facet := range snap.Facets {
		manifestFacets[kind] = model.ManifestFacet{Digest: facet.Digest, Status: facet.Status}

		// A facet with no digest has nothing to persist: this is the
		// unavailable case, and the degraded-with-zero-items case. A
		// degraded facet that did gather items still carries a digest
		// over them (set by the caller) and is written just like an
		// OK facet — whatever was observed is still evidence.
		if facet.Digest == "" {
			continue
		}

		encoded, err := model.EncodeFacetItems(facet.Items)
		if err != nil {
			return "", fmt.Errorf("store: put: encode facet %s: %w", kind, err)
		}
		blobHash, err := writeBlob(s.repo, encoded)
		if err != nil {
			return "", fmt.Errorf("store: put: write facet %s blob: %w", kind, err)
		}
		facetEntries = append(facetEntries, treeEntry{
			name: string(kind) + ".json",
			mode: filemode.Regular,
			hash: blobHash,
		})
		blobHashes[kind] = blobHash
	}
	facetsTreeHash, err := writeTree(s.repo, facetEntries)
	if err != nil {
		return "", fmt.Errorf("store: put: write facets tree: %w", err)
	}

	// Watched file content is stored as its own blob at its mirrored
	// real path, so editing one vhost does not rewrite the whole
	// config tree's object. ValidateSnapshot has already established
	// that every entry here is named by an item that records the hash
	// of exactly these bytes.
	configsTreeHash, err := s.writeConfigContents(snap)
	if err != nil {
		return "", err
	}

	manifest := model.Manifest{
		TakenAt:   snap.TakenAt,
		Trigger:   snap.Trigger,
		Label:     snap.Label,
		SessionID: snap.SessionID,
		Host:      snap.Host,
		SchemaVer: snap.SchemaVer,
		Facets:    manifestFacets,
	}
	manifestBytes, err := model.EncodeManifest(manifest)
	if err != nil {
		return "", fmt.Errorf("store: put: encode manifest: %w", err)
	}
	manifestBlobHash, err := writeBlob(s.repo, manifestBytes)
	if err != nil {
		return "", fmt.Errorf("store: put: write manifest blob: %w", err)
	}

	rootEntries := []treeEntry{
		{name: "manifest.json", mode: filemode.Regular, hash: manifestBlobHash},
		{name: "facets", mode: filemode.Dir, hash: facetsTreeHash},
	}
	if configsTreeHash != plumbing.ZeroHash {
		rootEntries = append(rootEntries, treeEntry{name: configsTreeName, mode: filemode.Dir, hash: configsTreeHash})
	}
	rootHash, err := writeTree(s.repo, rootEntries)
	if err != nil {
		return "", fmt.Errorf("store: put: write root tree: %w", err)
	}

	commitMessage := fmt.Sprintf("rewind snapshot (%s)\n", snap.Trigger)
	commitHash, err := writeCommit(s.repo, rootHash, parentHash, snap.TakenAt, commitMessage)
	if err != nil {
		return "", fmt.Errorf("store: put: write commit: %w", err)
	}

	// Ref update publishes the snapshot. Nothing above this line is
	// visible to any reader.
	if err := updateRefCAS(s.repo, refSnapshots(), commitHash, prevRef); err != nil {
		return "", fmt.Errorf("store: put: %w", err)
	}

	if snap.Label != "" {
		labelRefName := refLabel(snap.Label)
		prevLabelRef, err := readRef(s.repo, labelRefName)
		if err != nil {
			return "", err
		}
		if err := updateRefCAS(s.repo, labelRefName, commitHash, prevLabelRef); err != nil {
			return "", fmt.Errorf("store: put: %w", err)
		}
	}

	if err := s.writeIndexRow(ctx, snap, commitHash, parentHash, blobHashes); err != nil {
		return "", err
	}

	return model.SnapshotID(commitHash.String()), nil
}

// writeConfigContents writes a blob per watched file and assembles
// them into a tree mirroring their real paths, returning
// plumbing.ZeroHash when the snapshot carries no content.
//
// Facet kinds are visited in sorted order so that the resulting tree
// is a pure function of the snapshot's content, never of Go's map
// iteration order.
func (s *Store) writeConfigContents(snap model.Snapshot) (plumbing.Hash, error) {
	kinds := make([]string, 0, len(snap.Facets))
	for kind := range snap.Facets {
		kinds = append(kinds, string(kind))
	}
	sort.Strings(kinds)

	var files []nestedFile
	for _, kind := range kinds {
		for _, c := range snap.Facets[model.FacetKind(kind)].Contents {
			blobHash, err := writeBlob(s.repo, c.Data)
			if err != nil {
				return plumbing.ZeroHash, fmt.Errorf("store: put: write content blob %s: %w", c.Path, err)
			}
			files = append(files, nestedFile{
				path: strings.TrimPrefix(c.Path, "/"),
				// Always Regular: the file's real mode is recorded on
				// its item, and a tree entry mode that could drift
				// from it would split the source of truth.
				mode: filemode.Regular,
				hash: blobHash,
			})
		}
	}

	hash, err := writeNestedTree(s.repo, files)
	if err != nil {
		return plumbing.ZeroHash, fmt.Errorf("store: put: %w", err)
	}
	return hash, nil
}

func (s *Store) writeIndexRow(
	ctx context.Context,
	snap model.Snapshot,
	commitHash, parentHash plumbing.Hash,
	blobHashes map[model.FacetKind]plumbing.Hash,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: put: begin index tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var parentID any
	if parentHash != plumbing.ZeroHash {
		parentID = parentHash.String()
	}
	var sessionID any
	if snap.SessionID != "" {
		sessionID = string(snap.SessionID)
	}
	var label any
	if snap.Label != "" {
		label = snap.Label
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO snapshot (id, parent_id, taken_at, trigger, label, session_id, machine_id, boot_id, schema_ver, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'complete')`,
		commitHash.String(), parentID, snap.TakenAt.Format(rfc3339), string(snap.Trigger), label, sessionID,
		snap.Host.MachineID, snap.Host.BootID, snap.SchemaVer,
	); err != nil {
		return fmt.Errorf("store: put: insert snapshot row: %w", err)
	}

	for kind, facet := range snap.Facets {
		var errCol any
		if facet.Err != "" {
			errCol = facet.Err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO facet (snapshot_id, kind, status, digest, blob_oid, item_count, duration_ms, err)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			commitHash.String(), string(kind), string(facet.Status), facet.Digest, blobHashes[kind].String(),
			len(facet.Items), facet.Duration.Milliseconds(), errCol,
		); err != nil {
			return fmt.Errorf("store: put: insert facet row %s: %w", kind, err)
		}

		if facet.Digest != "" {
			if err := insertFacetItems(ctx, tx, facet); err != nil {
				return err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: put: commit index tx: %w", err)
	}
	return nil
}

// insertFacetItems populates the digest-keyed facet_item projection.
// The digest is content-addressed the same way the git blobs are, so
// once one snapshot has populated a digest's rows, every later
// snapshot with an unchanged facet contributes nothing further.
func insertFacetItems(ctx context.Context, tx *sql.Tx, facet model.Facet) error {
	var already int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM facet_item WHERE digest = ? LIMIT 1`, facet.Digest).Scan(&already); err != nil {
		return fmt.Errorf("store: put: check existing facet_item rows for digest %s: %w", facet.Digest, err)
	}
	if already > 0 {
		return nil
	}
	for _, item := range facet.Items {
		attrsJSON, err := marshalAttrs(item.Attrs)
		if err != nil {
			return fmt.Errorf("store: put: marshal attrs for %s: %w", item.Key, err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO facet_item (digest, item_key, attrs) VALUES (?, ?, ?)`,
			facet.Digest, string(item.Key), attrsJSON,
		); err != nil {
			return fmt.Errorf("store: put: insert facet_item %s: %w", item.Key, err)
		}
	}
	return nil
}
