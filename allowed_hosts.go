package main

import (
	"net"
	"strings"
	"sync"
	"time"
)

// AllowedHostEntry deliberately cannot represent a URL or client identity.
// IDs identify review targets within this volatile list, never a client.
type AllowedHostEntry struct {
	ID        uint64    `json:"id"`
	Host      string    `json:"host"`
	Timestamp time.Time `json:"timestamp"`
}

// AllowedHostLog is independent of ActivityLog and its statistics (NET-09).
type AllowedHostLog struct {
	mu          sync.Mutex
	entries     []AllowedHostEntry
	head, count int
	sequence    uint64
}

func NewAllowedHostLog(capacity int) *AllowedHostLog {
	if capacity < 1 {
		capacity = 1
	}
	return &AllowedHostLog{entries: make([]AllowedHostEntry, capacity)}
}
func (l *AllowedHostLog) Add(host string) {
	if l == nil {
		return
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, c := range host {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return
		}
	}
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil || strings.ContainsAny(host, "/:?#@\\ \t\r\n") {
		return
	}
	// Own only the hostname bytes: url.Hostname can be a substring backed by
	// the original URL allocation, which may contain a private path or query.
	host = strings.Clone(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.count {
		index := (l.head - 1 - i + len(l.entries)) % len(l.entries)
		if l.entries[index].Host != host {
			continue
		}
		// Move the retained hostname to newest without consuming capacity or
		// changing its draft target ID. IDs are never reassigned after eviction.
		entry := l.entries[index]
		entry.Timestamp = time.Now()
		newest := (l.head - 1 + len(l.entries)) % len(l.entries)
		for index != newest {
			next := (index + 1) % len(l.entries)
			l.entries[index] = l.entries[next]
			index = next
		}
		l.entries[newest] = entry
		return
	}
	l.sequence++
	l.entries[l.head] = AllowedHostEntry{ID: l.sequence, Host: host, Timestamp: time.Now()}
	l.head = (l.head + 1) % len(l.entries)
	if l.count < len(l.entries) {
		l.count++
	}
}
func (l *AllowedHostLog) Recent() []AllowedHostEntry {
	result := []AllowedHostEntry{}
	if l == nil {
		return result
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.count {
		result = append(result, l.entries[(l.head-1-i+len(l.entries))%len(l.entries)])
	}
	return result
}
func (l *AllowedHostLog) Entry(id uint64) (AllowedHostEntry, bool) {
	for _, e := range l.Recent() {
		if e.ID == id {
			return e, true
		}
	}
	return AllowedHostEntry{}, false
}
