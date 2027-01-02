package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

// Store provides access to the SQLite database for credentials, sessions,
// and user-created rules.
type Store struct {
	db                 *sql.DB
	blocklistRefreshes sync.Map // URL -> *blocklistRefreshState
}

// Open opens (or creates) the SQLite database at the given path and runs
// schema migrations. The directory is created if it doesn't exist.
func Open(dbPath string) (*Store, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}

	// foreign_keys pragma is per-connection so we pass it in the DSN
	// to ensure it's set on every connection the pool creates.
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	return s, nil
}

// Close closes the database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	// NET-06: an upgrade is not a new installation, even without accounts.
	var existing int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'credentials'").Scan(&existing); err != nil {
		return err
	}
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	if err := s.migrateNetwork(existing == 0); err != nil {
		return err
	}
	// Existing databases need a cache revision independent of timestamp
	// resolution and content, so identical refreshes still supersede old loads.
	if _, err := s.db.Exec("ALTER TABLE blocklist_cache ADD COLUMN revision INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("add blocklist cache revision: %w", err)
	}
	// Add is_admin column to existing databases. Ignore "duplicate column"
	// error for databases that already have it.
	s.db.Exec("ALTER TABLE credentials ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
	// Promote the earliest credential to admin if no admin exists yet.
	// Handles both fresh migrations of existing databases and the edge case
	// where the only admin credential was deleted.
	s.db.Exec(`UPDATE credentials SET is_admin = 1
		WHERE rowid = (SELECT MIN(rowid) FROM credentials)
		AND NOT EXISTS (SELECT 1 FROM credentials WHERE is_admin = 1)`)
	// Version 0 sessions may have been exposed in injected HTML. Revoke
	// them once, atomically with the version change, before serving traffic.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version == 0 {
		if _, err := tx.Exec("DELETE FROM sessions; PRAGMA user_version = 1"); err != nil {
			return err
		}
	}
	// Retire the per-account switch without creating subscriptions.
	if _, err := tx.Exec("DROP TABLE IF EXISTS tracking_cleanup"); err != nil {
		return err
	}
	return tx.Commit()
}

const schema = `
CREATE TABLE IF NOT EXISTS setup_successes (
	ip         TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
	id         TEXT PRIMARY KEY,
	public_key BLOB NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	is_admin   INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
	token         TEXT PRIMARY KEY,
	credential_id TEXT NOT NULL REFERENCES credentials(id),
	created_at    TEXT NOT NULL DEFAULT (datetime('now')),
	expires_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rules (
	id            INTEGER PRIMARY KEY,
	credential_id TEXT NOT NULL REFERENCES credentials(id),
	rule          TEXT NOT NULL,
	domain        TEXT NOT NULL DEFAULT '',
	enabled       INTEGER NOT NULL DEFAULT 1,
	created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS blocklist_subscriptions (
	id            INTEGER PRIMARY KEY,
	credential_id TEXT NOT NULL REFERENCES credentials(id),
	url           TEXT NOT NULL,
	name          TEXT NOT NULL DEFAULT '',
	enabled       INTEGER NOT NULL DEFAULT 1,
	created_at    TEXT NOT NULL DEFAULT (datetime('now')),
	UNIQUE(credential_id, url)
);

CREATE TABLE IF NOT EXISTS blocklist_cache (
	url        TEXT PRIMARY KEY,
	content    BLOB NOT NULL,
	fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
	revision   INTEGER NOT NULL DEFAULT 0
);
`
