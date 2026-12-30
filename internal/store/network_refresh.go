package store

import (
	"database/sql"
	"encoding/json"
	"sort"
)

// NetworkRefreshAttempt is transient. Content is written only to the list
// cache, never to the history record. Callers must fully validate it first.
type NetworkRefreshAttempt struct {
	URL            string
	Key            string
	Generation     uint64
	Content        []byte
	Error          string
	CachedFallback bool
}

type NetworkRefreshOutcome struct {
	URL            string `json:"url"`
	Status         string `json:"status"`
	CachedFallback bool   `json:"cachedFallback"`
	Error          string `json:"error,omitempty"`
	CacheRevision  int64  `json:"cacheRevision"`
	FetchedAt      string `json:"fetchedAt,omitempty"`
	AttemptedAt    string `json:"attemptedAt"`
}

type networkCacheMetadata struct {
	URL       string `json:"url"`
	Present   bool   `json:"present"`
	Revision  int64  `json:"revision"`
	FetchedAt string `json:"fetchedAt,omitempty"`
}

func refreshMetadata(tx *sql.Tx, url, key string) (networkCacheMetadata, error) {
	metadata := networkCacheMetadata{URL: url}
	err := tx.QueryRow("SELECT revision,fetched_at FROM blocklist_cache WHERE url=?", key).Scan(&metadata.Revision, &metadata.FetchedAt)
	if err == sql.ErrNoRows {
		return metadata, nil
	}
	metadata.Present = err == nil
	return metadata, err
}

// PublishNetworkRefresh holds URL locks only while publishing and auditing in
// one transaction. Sorted acquisition allows overlapping refresh batches.
func (s *Store) PublishNetworkRefresh(actor string, attempts []NetworkRefreshAttempt) ([]NetworkRefreshOutcome, error) {
	keys := []string{}
	seen := map[string]bool{}
	for _, a := range attempts {
		if !seen[a.Key] {
			keys = append(keys, a.Key)
			seen[a.Key] = true
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		s.blocklistRefresh(key).mu.Lock()
	}
	defer func() {
		for i := len(keys) - 1; i >= 0; i-- {
			s.blocklistRefresh(keys[i]).mu.Unlock()
		}
	}()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Obtain SQLite's writer lock before reading old cache metadata, avoiding
	// a deferred read-to-write upgrade racing an unrelated cache writer.
	if _, err := tx.Exec("UPDATE network_settings SET revision=revision WHERE id=1"); err != nil {
		return nil, err
	}
	previous := make([]networkCacheMetadata, 0, len(attempts))
	var attemptedAt string
	if err := tx.QueryRow("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").Scan(&attemptedAt); err != nil {
		return nil, err
	}
	results := make([]NetworkRefreshOutcome, 0, len(attempts))
	for _, a := range attempts {
		before, err := refreshMetadata(tx, a.URL, a.Key)
		if err != nil {
			return nil, err
		}
		previous = append(previous, before)
		outcome := NetworkRefreshOutcome{URL: a.URL, Status: "refreshed", AttemptedAt: attemptedAt}
		if a.Error != "" {
			outcome.Status = "failed"
			outcome.Error = a.Error
			outcome.CachedFallback = a.CachedFallback
		} else if s.blocklistRefresh(a.Key).generation != a.Generation {
			outcome.Status = "superseded"
		} else {
			if _, err := tx.Exec("INSERT INTO blocklist_cache (url,content,fetched_at) VALUES (?,?,datetime('now')) ON CONFLICT(url) DO UPDATE SET content=excluded.content,fetched_at=excluded.fetched_at,revision=blocklist_cache.revision+1", a.Key, a.Content); err != nil {
				return nil, err
			}
		}
		after, err := refreshMetadata(tx, a.URL, a.Key)
		if err != nil {
			return nil, err
		}
		outcome.CacheRevision = after.Revision
		outcome.FetchedAt = after.FetchedAt
		statusData, err := json.Marshal(outcome)
		if err != nil {
			return nil, err
		}
		// A superseded response must not replace the status of the newer attempt.
		if outcome.Status != "superseded" && s.blocklistRefresh(a.Key).generation == a.Generation {
			if _, err := tx.Exec("INSERT INTO network_refresh_status (url,outcome) VALUES (?,?) ON CONFLICT(url) DO UPDATE SET outcome=excluded.outcome", a.URL, string(statusData)); err != nil {
				return nil, err
			}
		}
		results = append(results, outcome)
	}
	data, err := json.Marshal(results)
	if err != nil {
		return nil, err
	}
	beforeData, err := json.Marshal(previous)
	if err != nil {
		return nil, err
	}
	if err := appendNetworkChange(tx, actor, "subscriptions.refresh", string(beforeData), string(data)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return results, nil
}

func (s *Store) NetworkRefreshStatuses() (map[string]NetworkRefreshOutcome, error) {
	rows, err := s.db.Query("SELECT url,outcome FROM network_refresh_status")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	statuses := map[string]NetworkRefreshOutcome{}
	for rows.Next() {
		var url, data string
		var outcome NetworkRefreshOutcome
		if err := rows.Scan(&url, &data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &outcome); err != nil {
			return nil, err
		}
		statuses[url] = outcome
	}
	return statuses, rows.Err()
}
