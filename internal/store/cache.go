package store

import (
	"database/sql"
	"fmt"
	"time"
)

// CachedBlocklist holds cached content for a blocklist URL.
type CachedBlocklist struct {
	URL       string
	Content   []byte
	FetchedAt time.Time
	revision  int64
}

// GetCachedBlocklist returns the cached content for a blocklist URL.
// Returns nil if no cache entry exists.
func (s *Store) GetCachedBlocklist(url string) (*CachedBlocklist, error) {
	var c CachedBlocklist
	var fetchedAt string
	err := s.db.QueryRow(
		"SELECT url, content, fetched_at, revision FROM blocklist_cache WHERE url = ?", url,
	).Scan(&c.URL, &c.Content, &fetchedAt, &c.revision)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get cached blocklist: %w", err)
	}
	var parseErr error
	c.FetchedAt, parseErr = time.Parse("2006-01-02 15:04:05", fetchedAt)
	if parseErr != nil {
		return nil, fmt.Errorf("parse fetched_at: %w", parseErr)
	}
	return &c, nil
}

// SetCachedBlocklist upserts the cache entry for a blocklist URL.
func (s *Store) SetCachedBlocklist(url string, content []byte) error {
	_, err := s.db.Exec(
		"INSERT INTO blocklist_cache (url, content, fetched_at) VALUES (?, ?, datetime('now')) "+
			"ON CONFLICT(url) DO UPDATE SET content = excluded.content, fetched_at = excluded.fetched_at, revision = blocklist_cache.revision + 1",
		url, content,
	)
	if err != nil {
		return fmt.Errorf("set cached blocklist: %w", err)
	}
	return nil
}

// CacheBlocklistDownload saves a lazy download only if its starting cache
// snapshot is still current. Explicit refreshes take precedence over older
// in-flight downloads, even when both finish within the same timestamp second.
// Returns false if another writer changed the cache in the meantime.
func (s *Store) CacheBlocklistDownload(url string, content []byte, previous *CachedBlocklist) (bool, error) {
	state := s.blocklistRefresh(url)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.active {
		return false, nil
	}
	var result sql.Result
	var err error
	if previous == nil {
		result, err = s.db.Exec(
			"INSERT INTO blocklist_cache (url, content, fetched_at) VALUES (?, ?, datetime('now')) ON CONFLICT(url) DO NOTHING",
			url, content,
		)
	} else {
		result, err = s.db.Exec(
			"UPDATE blocklist_cache SET content = ?, fetched_at = datetime('now'), revision = revision + 1 WHERE url = ? AND revision = ?",
			content, url, previous.revision,
		)
	}
	if err != nil {
		return false, fmt.Errorf("cache blocklist download: %w", err)
	}
	n, err := result.RowsAffected()
	return n != 0, err
}
