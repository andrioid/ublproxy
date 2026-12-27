package store

import "sync"

type blocklistRefreshState struct {
	mu         sync.Mutex
	generation uint64
	active     bool
}

func (s *Store) blocklistRefresh(url string) *blocklistRefreshState {
	state, _ := s.blocklistRefreshes.LoadOrStore(url, &blocklistRefreshState{})
	return state.(*blocklistRefreshState)
}

// BeginBlocklistRefresh reserves the next explicit refresh for this URL.
// Never hold the URL lock during downloads or validation. Different URLs have
// independent locks so a user's refresh cannot delay unrelated traffic.
func (s *Store) BeginBlocklistRefresh(url string) uint64 {
	state := s.blocklistRefresh(url)
	state.mu.Lock()
	defer state.mu.Unlock()
	state.generation++
	state.active = true
	return state.generation
}

// EndBlocklistRefresh releases explicit priority, including on download failure.
// Older refreshes cannot release the reservation of a newer refresh.
func (s *Store) EndBlocklistRefresh(url string, generation uint64) {
	state := s.blocklistRefresh(url)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.generation == generation {
		state.active = false
	}
}

// CacheBlocklistRefresh publishes only the latest-started explicit refresh.
// Callers must validate the entire download first. The persisted revision also
// supersedes lazy downloads that started before this refresh completed.
func (s *Store) CacheBlocklistRefresh(url string, content []byte, generation uint64) (bool, error) {
	state := s.blocklistRefresh(url)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.generation != generation {
		return false, nil
	}
	if err := s.SetCachedBlocklist(url, content); err != nil {
		return false, err
	}
	return true, nil
}
