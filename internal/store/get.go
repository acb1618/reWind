package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/rewind-project/rewind/internal/model"
)

// Get reads back a full snapshot by id.
//
// The SQLite snapshot row is required: a missing row returns
// ErrNotFound immediately, with no attempt to fall back to a bare git
// walk. Index-independent reads (reconstructing purely from git when
// the index row is gone) are left to a future doctor --reindex-style
// capability. Once the row is confirmed present, every subsequent read
// goes to git — the manifest and each facet blob are decoded and their
// digests re-verified against the manifest, as a defense-in-depth
// integrity check independent of go-git's own hash verification. Any
// failure at that stage returns ErrCorrupt, never a partial Snapshot.
func (s *Store) Get(ctx context.Context, id model.SnapshotID) (model.Snapshot, error) {
	row, err := s.snapshotRow(ctx, id)
	if err != nil {
		return model.Snapshot{}, err
	}

	hash := plumbing.NewHash(string(id))
	commit, err := s.repo.CommitObject(hash)
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("%w: read commit %s: %v", ErrCorrupt, id, err)
	}

	tree, err := commit.Tree()
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("%w: read tree for %s: %v", ErrCorrupt, id, err)
	}

	manifestBytes, err := readTreeFile(tree, "manifest.json")
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("%w: read manifest for %s: %v", ErrCorrupt, id, err)
	}
	manifest, err := model.DecodeManifest(manifestBytes)
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("%w: decode manifest for %s: %v", ErrCorrupt, id, err)
	}

	facets := make(map[model.FacetKind]model.Facet, len(manifest.Facets))
	for kind, mf := range manifest.Facets {
		facet, err := s.readFacet(tree, kind, mf, row)
		if err != nil {
			return model.Snapshot{}, err
		}
		facets[kind] = facet
	}

	var parent model.SnapshotID
	if len(commit.ParentHashes) > 0 {
		parent = model.SnapshotID(commit.ParentHashes[0].String())
	}

	return model.Snapshot{
		ID:        id,
		Parent:    parent,
		TakenAt:   manifest.TakenAt,
		Trigger:   manifest.Trigger,
		Label:     manifest.Label,
		SessionID: manifest.SessionID,
		Host:      manifest.Host,
		SchemaVer: manifest.SchemaVer,
		Facets:    facets,
	}, nil
}

type snapshotIndexRow struct {
	durationMS map[model.FacetKind]int64
	err        map[model.FacetKind]string
	collected  time.Time
}

func (s *Store) snapshotRow(ctx context.Context, id model.SnapshotID) (snapshotIndexRow, error) {
	var takenAtStr string
	if err := s.db.QueryRowContext(ctx, `SELECT taken_at FROM snapshot WHERE id = ?`, string(id)).Scan(&takenAtStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return snapshotIndexRow{}, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return snapshotIndexRow{}, fmt.Errorf("store: get: query snapshot row: %w", err)
	}
	takenAt, err := time.Parse(rfc3339, takenAtStr)
	if err != nil {
		return snapshotIndexRow{}, fmt.Errorf("store: get: parse taken_at: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT kind, duration_ms, err FROM facet WHERE snapshot_id = ?`, string(id))
	if err != nil {
		return snapshotIndexRow{}, fmt.Errorf("store: get: query facet rows: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := snapshotIndexRow{
		durationMS: map[model.FacetKind]int64{},
		err:        map[model.FacetKind]string{},
		collected:  takenAt,
	}
	for rows.Next() {
		var kind string
		var durationMS int64
		var errCol sql.NullString
		if err := rows.Scan(&kind, &durationMS, &errCol); err != nil {
			return snapshotIndexRow{}, fmt.Errorf("store: get: scan facet row: %w", err)
		}
		out.durationMS[model.FacetKind(kind)] = durationMS
		if errCol.Valid {
			out.err[model.FacetKind(kind)] = errCol.String
		}
	}
	if err := rows.Err(); err != nil {
		return snapshotIndexRow{}, fmt.Errorf("store: get: iterate facet rows: %w", err)
	}
	return out, nil
}

func (s *Store) readFacet(tree *object.Tree, kind model.FacetKind, mf model.ManifestFacet, row snapshotIndexRow) (model.Facet, error) {
	facet := model.Facet{
		Kind:        kind,
		Status:      mf.Status,
		Digest:      mf.Digest,
		CollectedAt: row.collected.UTC(),
		Duration:    time.Duration(row.durationMS[kind]) * time.Millisecond,
		Err:         row.err[kind],
	}

	if mf.Digest == "" {
		return facet, nil
	}

	content, err := readTreeFile(tree, "facets/"+string(kind)+".json")
	if err != nil {
		return model.Facet{}, fmt.Errorf("%w: read facet %s: %v", ErrCorrupt, kind, err)
	}

	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != mf.Digest {
		return model.Facet{}, fmt.Errorf("%w: facet %s content does not match manifest digest", ErrCorrupt, kind)
	}

	items, err := model.DecodeFacetItems(content)
	if err != nil {
		return model.Facet{}, fmt.Errorf("%w: decode facet %s: %v", ErrCorrupt, kind, err)
	}
	facet.Items = items
	return facet, nil
}
