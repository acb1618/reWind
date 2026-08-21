package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// RetentionPolicy controls how aggressively Prune thins the index.
// Zero-valued fields fall back to DefaultRetentionPolicy's values.
type RetentionPolicy struct {
	// KeepAll: every snapshot taken within this long of now survives.
	KeepAll time.Duration
	// Hourly: beyond KeepAll and within this long of now, only the
	// most recent snapshot per UTC hour survives.
	Hourly time.Duration
	// Daily: beyond Hourly and within this long of now, only the most
	// recent snapshot per UTC calendar day survives. Anything older
	// than this is dropped, unless labelled.
	Daily time.Duration
}

// DefaultRetentionPolicy returns the ADR's stated default: keep
// everything for 7 days, hourly for 30 days, daily for a year.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		KeepAll: 7 * 24 * time.Hour,
		Hourly:  30 * 24 * time.Hour,
		Daily:   365 * 24 * time.Hour,
	}
}

func (p RetentionPolicy) withDefaults() RetentionPolicy {
	d := DefaultRetentionPolicy()
	if p.KeepAll <= 0 {
		p.KeepAll = d.KeepAll
	}
	if p.Hourly <= 0 {
		p.Hourly = d.Hourly
	}
	if p.Daily <= 0 {
		p.Daily = d.Daily
	}
	return p
}

// PruneResult tallies what a Prune call did.
type PruneResult struct {
	Considered   int
	Deleted      int
	Kept         int
	KeptLabelled int
}

type pruneRow struct {
	id       string
	parentID string
	takenAt  time.Time
	label    string
}

// Prune applies policy to the SQLite index only. Git history is never
// touched: under this store's linear commit chain, an interior pruned
// snapshot would remain reachable as an ancestor of every later
// commit regardless, so there is nothing Prune could safely reclaim
// at the object level without rewriting history — which the ADR
// forbids. Prune deletes snapshot/facet rows (facet cascades via the
// schema's ON DELETE CASCADE) and garbage-collects any facet_item
// rows left with no surviving facet reference. A labelled snapshot is
// never pruned, regardless of age.
func (s *Store) Prune(ctx context.Context, policy RetentionPolicy) (PruneResult, error) {
	policy = policy.withDefaults()

	unlock, err := acquireWriteLock(ctx, s.lockPath)
	if err != nil {
		return PruneResult{}, err
	}
	defer func() { _ = unlock() }()

	all, err := s.pruneCandidates(ctx)
	if err != nil {
		return PruneResult{}, err
	}

	result, toDelete := classifyForPrune(all, s.now().UTC(), policy)
	if len(toDelete) == 0 {
		return result, nil
	}

	rewrites := bridgeParentChain(all, toDelete)
	if err := s.deleteSnapshots(ctx, toDelete, rewrites); err != nil {
		return PruneResult{}, err
	}
	result.Deleted = len(toDelete)
	return result, nil
}

func (s *Store) pruneCandidates(ctx context.Context) ([]pruneRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, parent_id, taken_at, label FROM snapshot ORDER BY taken_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: prune: query snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var all []pruneRow
	for rows.Next() {
		var id, takenAtStr string
		var parentID, label sql.NullString
		if err := rows.Scan(&id, &parentID, &takenAtStr, &label); err != nil {
			return nil, fmt.Errorf("store: prune: scan row: %w", err)
		}
		takenAt, err := time.Parse(rfc3339, takenAtStr)
		if err != nil {
			return nil, fmt.Errorf("store: prune: parse taken_at: %w", err)
		}
		all = append(all, pruneRow{id: id, parentID: parentID.String, takenAt: takenAt.UTC(), label: label.String})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: prune: iterate rows: %w", err)
	}
	return all, nil
}

// bridgeParentChain computes, for every surviving row whose parent_id
// points at a row being deleted, the parent_id it must be rewritten to
// instead: the nearest surviving ancestor, walking up through however
// many consecutive deleted rows sit in between, or "" if the entire
// remaining ancestry was pruned too. Without this, deleting a row
// still referenced by a surviving row's parent_id would violate the
// snapshot table's self-referencing foreign key — Prune only removes
// index rows, so the index's own parent chain has to stay internally
// consistent across the gap it leaves.
func bridgeParentChain(all []pruneRow, toDelete []string) map[string]string {
	byID := make(map[string]pruneRow, len(all))
	for _, r := range all {
		byID[r.id] = r
	}
	deleted := make(map[string]bool, len(toDelete))
	for _, id := range toDelete {
		deleted[id] = true
	}

	rewrites := make(map[string]string)
	for _, r := range all {
		if deleted[r.id] || r.parentID == "" || !deleted[r.parentID] {
			continue
		}
		parent := r.parentID
		for parent != "" && deleted[parent] {
			parent = byID[parent].parentID
		}
		rewrites[r.id] = parent
	}
	return rewrites
}

// classifyForPrune decides, for each candidate ordered newest first,
// whether it survives. Within a bucket (hour or day), the first row
// encountered is the newest — since the input is already ordered
// newest first — so it is the one that survives.
func classifyForPrune(all []pruneRow, now time.Time, policy RetentionPolicy) (PruneResult, []string) {
	result := PruneResult{Considered: len(all)}
	hourSeen := map[time.Time]bool{}
	daySeen := map[time.Time]bool{}

	var toDelete []string
	for _, r := range all {
		if r.label != "" {
			result.KeptLabelled++
			continue
		}
		age := now.Sub(r.takenAt)
		switch {
		case age <= policy.KeepAll:
			result.Kept++
		case age <= policy.Hourly:
			bucket := r.takenAt.Truncate(time.Hour)
			if hourSeen[bucket] {
				toDelete = append(toDelete, r.id)
			} else {
				hourSeen[bucket] = true
				result.Kept++
			}
		case age <= policy.Daily:
			bucket := r.takenAt.Truncate(24 * time.Hour)
			if daySeen[bucket] {
				toDelete = append(toDelete, r.id)
			} else {
				daySeen[bucket] = true
				result.Kept++
			}
		default:
			toDelete = append(toDelete, r.id)
		}
	}
	return result, toDelete
}

func (s *Store) deleteSnapshots(ctx context.Context, ids []string, rewrites map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: prune: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Bridge the index-level parent chain across the rows about to be
	// deleted before deleting them, so no surviving row's parent_id
	// ever points at a row that no longer exists.
	for id, newParent := range rewrites {
		var newParentArg any
		if newParent != "" {
			newParentArg = newParent
		}
		if _, err := tx.ExecContext(ctx, `UPDATE snapshot SET parent_id = ? WHERE id = ?`, newParentArg, id); err != nil {
			return fmt.Errorf("store: prune: rewrite parent_id for %s: %w", id, err)
		}
	}

	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM snapshot WHERE id = ?`, id); err != nil {
			return fmt.Errorf("store: prune: delete snapshot %s: %w", id, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM facet_item WHERE digest NOT IN (SELECT digest FROM facet)`); err != nil {
		return fmt.Errorf("store: prune: garbage-collect facet_item: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: prune: commit: %w", err)
	}
	return nil
}
