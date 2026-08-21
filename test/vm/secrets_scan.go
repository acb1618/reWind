//go:build integration

package vm

import (
	"bytes"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	_ "modernc.org/sqlite"
)

// scanStoreForValue reports every surface in a pulled-down copy of a
// rewind store — its git objects, every SQLite value, and the raw
// bytes of every file under the store root — that contains needle.
//
// This mirrors test/secretgate's own scan technique (decompress every
// git object rather than trust a raw directory scan, since loose
// objects are zlib-compressed; discover SQLite tables generically from
// sqlite_master rather than a hardcoded column list; sweep raw files
// for whatever no query or object walk returns, like freelist pages or
// an uncheckpointed WAL) but is reimplemented here rather than
// imported from it: test/secretgate is an unexported package whose
// functions take *testing.T and call t.Fatalf directly, tightly
// coupled to running in-process against a store it built itself. This
// harness needs the same technique against a store pulled off a real
// VM instead, so it gets its own small, *testing.T-free copy that
// returns hits for the caller to report.
func scanStoreForValue(storePath, needle string) ([]string, error) {
	var hits []string

	repo, err := git.PlainOpen(filepath.Join(storePath, "store"))
	if err != nil {
		return nil, fmt.Errorf("open git repo: %w", err)
	}
	iter, err := repo.Storer.IterEncodedObjects(plumbing.AnyObject)
	if err != nil {
		return nil, fmt.Errorf("iterate git objects: %w", err)
	}
	err = iter.ForEach(func(obj plumbing.EncodedObject) error {
		r, err := obj.Reader()
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(needle)) {
			hits = append(hits, fmt.Sprintf("git object %s (%s)", obj.Hash(), obj.Type()))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk git objects: %w", err)
	}

	dbPath := filepath.Join(storePath, "index.db")
	if _, statErr := os.Stat(dbPath); statErr == nil {
		sqliteHits, err := scanSQLiteForValue(dbPath, needle)
		if err != nil {
			return nil, err
		}
		hits = append(hits, sqliteHits...)
	}

	walkErr := filepath.Walk(storePath, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || !info.Mode().IsRegular() {
			return nil //nolint:nilerr // an unreadable file just can't contribute a hit; it is not this scan's concern
		}
		b, readErr := os.ReadFile(path) //nolint:gosec // G304: path comes from walking a store this test itself pulled down
		if readErr != nil {
			return nil
		}
		if bytes.Contains(b, []byte(needle)) {
			rel, _ := filepath.Rel(storePath, path)
			hits = append(hits, "raw file "+rel)
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("walk store files: %w", walkErr)
	}

	return hits, nil
}

func scanSQLiteForValue(dbPath, needle string) ([]string, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open index.db: %w", err)
	}
	defer func() { _ = db.Close() }()

	tables, err := sqliteTableNames(db)
	if err != nil {
		return nil, err
	}

	var hits []string
	for _, table := range tables {
		tableHits, err := scanSQLiteTable(db, table, needle)
		if err != nil {
			return nil, err
		}
		hits = append(hits, tableHits...)
	}
	return hits, nil
}

func sqliteTableNames(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, fmt.Errorf("read sqlite_master: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(name, "sqlite_") {
			tables = append(tables, name)
		}
	}
	return tables, rows.Err()
}

func scanSQLiteTable(db *sql.DB, table, needle string) ([]string, error) {
	rows, err := db.Query(`SELECT * FROM "` + table + `"`) //nolint:gosec // G202: table came from this database's own sqlite_master
	if err != nil {
		return nil, nil //nolint:nilerr // an index or a view, not a table — nothing to scan
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return nil, nil //nolint:nilerr // no columns to scan
	}
	var hits []string
	for rows.Next() {
		cells := make([]any, len(cols))
		for i := range cells {
			cells[i] = new(sql.RawBytes)
		}
		if err := rows.Scan(cells...); err != nil {
			continue
		}
		for _, c := range cells {
			if bytes.Contains(*c.(*sql.RawBytes), []byte(needle)) { //nolint:forcetypeassert // this slice is built as []*sql.RawBytes two lines above
				hits = append(hits, "sqlite table "+table)
				break
			}
		}
	}
	return hits, rows.Err()
}
