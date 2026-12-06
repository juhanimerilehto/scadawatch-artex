// Package store is ARTEX Lite's persistence: one SQLite file per workspace.
//
// It replaces ARTEX's PostgreSQL schema (≈66 tables) with the tables the agent
// loop needs. The database uses WAL mode and a single connection: Lite is one
// process, and serializing writes in SQLite makes intent claims atomic without
// PostgreSQL's row locks.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, keeps CGO_ENABLED=0
)

//go:embed schema.sql
var schemaV1 string

// SchemaVersion is the schema version this build writes.
const SchemaVersion = 2

// Store is an open workspace database.
type Store struct {
	db *sql.DB
	// Now returns the current time. Tests replace it.
	Now func() time.Time
}

// Open opens (and if needed creates and migrates) the database at path.
func Open(ctx context.Context, path string) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, Now: time.Now}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return s, nil
}

// migrations[n] upgrades a database from schema v(n-1) to vn. A new database
// gets schema.sql, which is always the latest version.
var migrations = map[int]string{
	2: `ALTER TABLE llm_usage ADD COLUMN cache_read_tokens INTEGER NOT NULL DEFAULT 0;`,
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Version returns the schema version stored in the database.
func (s *Store) Version(ctx context.Context) (int, error) {
	var v int
	err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v)
	return v, err
}

func (s *Store) migrate(ctx context.Context) error {
	v, err := s.Version(ctx)
	if err != nil {
		return err
	}
	switch {
	case v == SchemaVersion:
		return nil
	case v > SchemaVersion:
		return fmt.Errorf("database schema v%d is newer than this build (v%d); upgrade artex-lite-hornet", v, SchemaVersion)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if v == 0 {
		if _, err := tx.ExecContext(ctx, schemaV1); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
	} else {
		for next := v + 1; next <= SchemaVersion; next++ {
			if _, err := tx.ExecContext(ctx, migrations[next]); err != nil {
				return fmt.Errorf("migrate to schema v%d: %w", next, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) nowMS() int64 { return s.Now().UnixMilli() }

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")
