package main

import (
	"log/slog"
	"sync"
	"time"

	"ublproxy/internal/store"
)

// caTrustTracker remembers successful intercepted TLS for setup prompts ONLY.
// Restored records must never affect authentication, rules or the handshake
// circuit breaker: a reassigned DHCP address may belong to a different device.
type caTrustTracker struct {
	mu      sync.Mutex
	trusted map[string]time.Time
	now     func() time.Time
	store   *store.Store
}

func newCATrustTracker() *caTrustTracker {
	return &caTrustTracker{trusted: make(map[string]time.Time), now: time.Now}
}

func loadCATrustTracker(db *store.Store, now func() time.Time) (*caTrustTracker, error) {
	t := newCATrustTracker()
	t.now = now
	t.store = db
	if db == nil {
		return t, nil
	}
	records, err := db.LoadSetupSuccesses(now())
	if err != nil {
		return nil, err
	}
	t.trusted = records
	return t, nil
}

// Prune on reads and successes as well as startup, without renewing timestamps.
// The lock also serializes persistent writes from concurrent TLS handshakes.
func (t *caTrustTracker) expire(now time.Time) {
	expired := false
	for ip, expiry := range t.trusted {
		if !now.Before(expiry) {
			delete(t.trusted, ip)
			expired = true
		}
	}
	if expired && t.store != nil {
		if err := t.store.ExpireSetupSuccesses(now); err != nil {
			slog.Warn("expire setup memory", "err", err)
		}
	}
}
func (t *caTrustTracker) isTrusted(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire(t.now())
	_, ok := t.trusted[normalizeIP(ip)]
	return ok
}
func (t *caTrustTracker) markTrusted(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.expire(now)
	ip = normalizeIP(ip)
	expires := now.Add(24 * time.Hour)
	t.trusted[ip] = expires
	if t.store != nil {
		if err := t.store.SaveSetupSuccess(ip, expires); err != nil {
			slog.Warn("save setup memory", "err", err)
		}
	}
}
