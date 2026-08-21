package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// SnapshotMeta is the lightweight, index-only view of a snapshot
// returned by List.
type SnapshotMeta struct {
	ID        model.SnapshotID
	ParentID  model.SnapshotID
	TakenAt   time.Time
	Trigger   model.Trigger
	Label     string
	SessionID model.SessionID
	Status    string
}

// ListFilter narrows List's results. A zero-valued field means "no
// constraint" for that dimension.
type ListFilter struct {
	Since   *time.Time
	Until   *time.Time
	Label   string
	Trigger model.Trigger
	Limit   int
}

// List returns snapshot metadata matching filter, most recent first.
// It is pure SQL — no git access, no lock, since readers do not take
// the store's write lock.
func (s *Store) List(ctx context.Context, filter ListFilter) ([]SnapshotMeta, error) {
	query := strings.Builder{}
	query.WriteString(`SELECT id, parent_id, taken_at, trigger, label, session_id, status FROM snapshot WHERE 1=1`)
	var args []any

	if filter.Since != nil {
		query.WriteString(` AND taken_at >= ?`)
		args = append(args, filter.Since.UTC().Format(rfc3339))
	}
	if filter.Until != nil {
		query.WriteString(` AND taken_at <= ?`)
		args = append(args, filter.Until.UTC().Format(rfc3339))
	}
	if filter.Label != "" {
		query.WriteString(` AND label = ?`)
		args = append(args, filter.Label)
	}
	if filter.Trigger != "" {
		query.WriteString(` AND trigger = ?`)
		args = append(args, string(filter.Trigger))
	}
	query.WriteString(` ORDER BY taken_at DESC`)
	if filter.Limit > 0 {
		query.WriteString(` LIMIT ?`)
		args = append(args, filter.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []SnapshotMeta
	for rows.Next() {
		var (
			id, takenAtStr, trigger, status string
			parentID, label, sessionID      sql.NullString
		)
		if err := rows.Scan(&id, &parentID, &takenAtStr, &trigger, &label, &sessionID, &status); err != nil {
			return nil, fmt.Errorf("store: list: scan row: %w", err)
		}
		takenAt, err := time.Parse(rfc3339, takenAtStr)
		if err != nil {
			return nil, fmt.Errorf("store: list: parse taken_at: %w", err)
		}
		out = append(out, SnapshotMeta{
			ID:        model.SnapshotID(id),
			ParentID:  model.SnapshotID(parentID.String),
			TakenAt:   takenAt.UTC(),
			Trigger:   model.Trigger(trigger),
			Label:     label.String,
			SessionID: model.SessionID(sessionID.String),
			Status:    status,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list: iterate rows: %w", err)
	}
	return out, nil
}
