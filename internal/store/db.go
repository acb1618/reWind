package store

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

// openDB opens the SQLite index at dbPath with the pragmas the ADR
// requires (WAL journalling, full sync, foreign keys enforced) applied
// via the DSN so that every pooled connection gets them, not just the
// first. The path is concatenated raw after "file:", matching
// modernc.org/sqlite's own documented DSN pattern — the library treats
// everything before the first '?' as an opaque filename/URI passed
// through to SQLite, not something to percent-encode.
func openDB(dbPath string) (*sql.DB, error) {
	dsn := "file:" + dbPath +
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open index.db: %w", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: open index.db: %w", err)
	}
	return db, nil
}
