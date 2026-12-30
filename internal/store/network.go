package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

var ErrNetworkConflict = errors.New("network settings changed; reload before saving")

type NetworkRule struct {
	ID      string `json:"id"`
	Rule    string `json:"rule"`
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
}

type NetworkSubscription struct {
	ID      string `json:"id"`
	URL     string `json:"url"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type NetworkExclusion struct {
	Source string `json:"source"`
	Rule   string `json:"rule"`
}

// NetworkState is a small configuration document, never downloaded list bodies.
// One revision covers it so edits from different admins cannot lose updates.
type NetworkState struct {
	Revision      int64                 `json:"revision"`
	Rules         []NetworkRule         `json:"rules"`
	Subscriptions []NetworkSubscription `json:"subscriptions"`
	Exclusions    []NetworkExclusion    `json:"exclusions"`
	Onboarding    string                `json:"onboarding"`
}

type NetworkChange struct {
	ID     int64  `json:"id"`
	Actor  string `json:"actor"`
	Time   string `json:"time"`
	Action string `json:"action"`
	Before string `json:"before"`
	After  string `json:"after"`
}

func (s *Store) migrateNetwork(fresh bool) error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS network_settings (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, content TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS network_history (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, time TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), action TEXT NOT NULL, before_value TEXT NOT NULL, after_value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS network_history_no_update BEFORE UPDATE ON network_history BEGIN SELECT RAISE(ABORT, 'history is append only'); END;
CREATE TRIGGER IF NOT EXISTS network_history_no_delete BEFORE DELETE ON network_history BEGIN SELECT RAISE(ABORT, 'history is append only'); END;`)
	if err != nil {
		return err
	}
	state := NetworkState{Rules: []NetworkRule{}, Subscriptions: []NetworkSubscription{}, Exclusions: []NetworkExclusion{}, Onboarding: "unavailable"}
	if fresh {
		state.Onboarding = "pending"
	}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT INTO network_settings (id, revision, content) VALUES (1, 0, ?) ON CONFLICT(id) DO NOTHING", string(b))
	return err
}

func (s *Store) NetworkState() (NetworkState, error) {
	var state NetworkState
	var content string
	err := s.db.QueryRow("SELECT content FROM network_settings WHERE id=1").Scan(&content)
	if err != nil {
		return state, err
	}
	err = json.Unmarshal([]byte(content), &state)
	return state, err
}

// NET-04, NET-05: the compare-and-swap and audit entry are one transaction.
// Perform the write first to obtain SQLite's writer lock before reading old state.
func (s *Store) SaveNetworkState(actor string, expected int64, state NetworkState, action string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE network_settings SET revision=revision+1 WHERE id=1 AND revision=?", expected)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNetworkConflict
	}
	var before string
	if err := tx.QueryRow("SELECT content FROM network_settings WHERE id=1").Scan(&before); err != nil {
		return err
	}
	state.Revision = expected + 1
	after, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE network_settings SET content=? WHERE id=1", string(after)); err != nil {
		return err
	}
	if err := appendNetworkChange(tx, actor, action, before, string(after)); err != nil {
		return err
	}
	return tx.Commit()
}

func appendNetworkChange(tx *sql.Tx, actor, action, before, after string) error {
	_, err := tx.Exec("INSERT INTO network_history (actor,action,before_value,after_value) VALUES (?,?,?,?)", actor, action, before, after)
	return err
}

// RecordNetworkRefresh stores outcomes, not contents. It does not change settings
// revisions: an in-flight refresh must not make an unrelated editor stale.
func (s *Store) RecordNetworkRefresh(actor, outcome string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := appendNetworkChange(tx, actor, "subscriptions.refresh", "null", outcome); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) NetworkHistory(before int64, limit int) ([]NetworkChange, error) {
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	rows, err := s.db.Query("SELECT id,actor,time,action,before_value,after_value FROM network_history WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT ?", before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	changes := []NetworkChange{}
	for rows.Next() {
		var c NetworkChange
		if err := rows.Scan(&c.ID, &c.Actor, &c.Time, &c.Action, &c.Before, &c.After); err != nil {
			return nil, err
		}
		changes = append(changes, c)
	}
	return changes, rows.Err()
}

func (s *Store) IsFirstCredential(id string) (bool, error) {
	var first bool
	err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM credentials WHERE id=? AND rowid=(SELECT MIN(rowid) FROM credentials))", id).Scan(&first)
	return first, err
}
