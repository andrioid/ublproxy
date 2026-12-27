package main

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"ublproxy/internal/store"
)

const setupFlushInterval = time.Second
const setupShutdownTimeout = 5 * time.Second

// caTrustTracker remembers successful intercepted TLS for setup prompts ONLY.
// Restored records must never affect authentication, rules or the handshake
// circuit breaker: a reassigned DHCP address may belong to a different device.
type caTrustTracker struct {
	mu          sync.Mutex
	trusted     map[string]time.Time
	pending     map[string]time.Time
	pruneNeeded bool
	closed      bool
	now         func() time.Time
	store       *store.Store
	flushMu     sync.Mutex // Serializes persistence only, never held by traffic.
}

func newCATrustTracker() *caTrustTracker {
	return &caTrustTracker{trusted: make(map[string]time.Time), pending: make(map[string]time.Time), now: time.Now}
}

// Loading/pruning the database happens before listeners accept traffic.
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

func (t *caTrustTracker) isTrusted(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	ip = normalizeIP(ip)
	expiry, ok := t.trusted[ip]
	if ok && !t.now().Before(expiry) {
		delete(t.trusted, ip)
		t.pruneNeeded = true
		return false
	}
	return ok
}

func (t *caTrustTracker) markTrusted(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	ip = normalizeIP(ip)
	expires := t.now().Add(24 * time.Hour)
	t.trusted[ip] = expires
	// One pending value per IP coalesces repeated handshakes. Persistence never
	// chooses the timestamp: delayed writes cannot extend the 24-hour window.
	if t.store != nil {
		t.pending[ip] = expires
	}
}

// flush performs SQLite work entirely outside the mutex used by traffic.
// Failed batches are retried, keeping any newer renewal queued in the meantime.
func (t *caTrustTracker) flush(ctx context.Context) error {
	t.flushMu.Lock()
	defer t.flushMu.Unlock()
	t.mu.Lock()
	now := t.now()
	for ip, expiry := range t.trusted {
		if !now.Before(expiry) {
			delete(t.trusted, ip)
			t.pruneNeeded = true
		}
	}
	pending := t.pending
	prune := t.pruneNeeded
	t.pending = make(map[string]time.Time)
	t.pruneNeeded = false
	t.mu.Unlock()
	if t.store == nil || len(pending) == 0 && !prune {
		return nil
	}
	if err := t.store.ApplySetupSuccesses(ctx, now, pending); err != nil {
		t.mu.Lock()
		for ip, expiry := range pending {
			if expiry.After(t.pending[ip]) {
				t.pending[ip] = expiry
			}
		}
		t.pruneNeeded = t.pruneNeeded || prune
		t.mu.Unlock()
		return err
	}
	return nil
}

// runPersistence owns all runtime database writes, including expiry cleanup.
// The caller stops traffic first, cancels this worker, and waits for the final
// flush before closing the database. Abrupt termination may lose a pending batch.
func (t *caTrustTracker) runPersistence(ctx context.Context) error {
	ticker := time.NewTicker(setupFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := t.flush(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("persist setup memory", "err", err)
			}
		case <-ctx.Done():
			t.mu.Lock()
			t.closed = true
			t.mu.Unlock()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), setupShutdownTimeout)
			defer cancel()
			return t.flush(shutdownCtx)
		}
	}
}
