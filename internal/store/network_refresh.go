package store

import (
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
	results := make([]NetworkRefreshOutcome, 0, len(attempts))
	for _, a := range attempts {
		outcome := NetworkRefreshOutcome{URL: a.URL, Status: "refreshed"}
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
		results = append(results, outcome)
	}
	data, err := json.Marshal(results)
	if err != nil {
		return nil, err
	}
	if err := appendNetworkChange(tx, actor, "subscriptions.refresh", "null", string(data)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return results, nil
}
