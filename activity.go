package main

import (
	"sync"
	"time"
	"ublproxy/internal/blocklist"
)

// Activity types for the proxy event log.
const (
	ActivityBlocked         = "blocked"
	ActivityAllowed         = "allowed"
	ActivityPassthrough     = "passthrough"
	ActivityAutoPassthrough = "auto-passthrough"
	ActivityElementHidden   = "element-hidden"
	ActivityDNSBlocked      = "dns-blocked"
)

// ActivityEntry represents a single proxy event.
type ActivityEntry struct {
	ID        uint64                  `json:"id"`
	Scope     string                  `json:"scope,omitempty"`
	Sources   []blocklist.SourceEntry `json:"sources,omitempty"`
	Revision  int64                   `json:"revision"`
	Timestamp time.Time               `json:"timestamp"`
	Type      string                  `json:"type"`
	Host      string                  `json:"host"`
	URL       string                  `json:"url,omitempty"`
	Rule      string                  `json:"rule,omitempty"`
	IP        string                  `json:"ip"`
	User      string                  `json:"user"`
}

// ActivityLog is a thread-safe ring buffer of recent proxy events. It is
// deliberately kept in memory only, so logging costs no disk I/O.
type ActivityLog struct {
	sequence uint64
	mu       sync.Mutex
	entries  []ActivityEntry
	head     int
	count    int
}

// NewActivityLog creates a ring buffer with the given capacity.
func NewActivityLog(capacity int) *ActivityLog {
	return &ActivityLog{
		entries: make([]ActivityEntry, capacity),
	}
}

// Add records a new event in the ring buffer.
func (l *ActivityLog) Add(entry ActivityEntry) {
	// NET-09: legacy callers cannot retain full allowed events in this buffer.
	if entry.Type == ActivityAllowed {
		return
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}
	l.mu.Lock()
	l.sequence++
	entry.ID = l.sequence
	l.entries[l.head] = entry
	l.head = (l.head + 1) % len(l.entries)
	if l.count < len(l.entries) {
		l.count++
	}
	l.mu.Unlock()
}

func (l *ActivityLog) Entry(id uint64) (ActivityEntry, bool) {
	if l == nil {
		return ActivityEntry{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.count {
		entry := l.entries[(l.head-1-i+len(l.entries))%len(l.entries)]
		if entry.ID == id {
			return entry, true
		}
	}
	return ActivityEntry{}, false
}

// Recent returns the most recent entries, newest first.
// If limit <= 0 or limit > count, returns all stored entries.
func (l *ActivityLog) Recent(limit int) []ActivityEntry {
	l.mu.Lock()
	defer l.mu.Unlock()

	if limit <= 0 || limit > l.count {
		limit = l.count
	}
	if limit == 0 {
		return nil
	}

	result := make([]ActivityEntry, limit)
	for i := range limit {
		// Walk backwards from head
		idx := (l.head - 1 - i + len(l.entries)) % len(l.entries)
		result[i] = l.entries[idx]
	}
	return result
}

// Stats returns summary counts by type from the current buffer contents.
func (l *ActivityLog) Stats() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()

	stats := make(map[string]int)
	for i := range l.count {
		idx := (l.head - 1 - i + len(l.entries)) % len(l.entries)
		stats[l.entries[idx].Type]++
	}
	return stats
}
