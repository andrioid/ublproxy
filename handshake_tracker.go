package main

import (
	"errors"
	"net"
	"sync"
	"time"
)

// Circuit breaker settings for auto-passthrough of cert-pinned hosts.
// A client that rejects our certificate is tunneled directly to that host on
// its next connection. Other handshake errors (EOF, reset, timeout) may just
// be a bad network, so they only trip after repeated failures.
const (
	handshakeFailureThreshold = 3
	handshakeFailureWindow    = 10 * time.Minute
	handshakeTrippedTTL       = 1 * time.Hour
	// handshakeTrippedMemory is how long after a trip a single failure of
	// any kind trips again.
	handshakeTrippedMemory = 24 * time.Hour
	// handshakeClientMemory is how long a client counts as trusting the CA
	// after its last MITM handshake. Its IP may be reassigned later.
	handshakeClientMemory  = 24 * time.Hour
	handshakePruneInterval = 1 * time.Minute
)

type handshakeKey struct {
	clientIP string
	host     string
}

type failureRecord struct {
	count     int
	firstSeen time.Time
	trippedAt time.Time // zero = never tripped
}

// active returns whether the record currently causes passthrough.
func (r *failureRecord) active(now time.Time) bool {
	return !r.trippedAt.IsZero() && now.Before(r.trippedAt.Add(handshakeTrippedTTL))
}

// stale returns whether the record no longer affects any decision.
func (r *failureRecord) stale(now time.Time) bool {
	if !r.trippedAt.IsZero() {
		return now.After(r.trippedAt.Add(handshakeTrippedMemory))
	}
	return now.After(r.firstSeen.Add(handshakeFailureWindow))
}

// handshakeTracker implements a circuit breaker for TLS handshake failures.
// When a client rejects the proxy's MITM certificate for a host (e.g. due to
// certificate pinning), that client is switched to passthrough for that host.
// State is kept per client so one device can't turn off filtering for others.
//
// State is deliberately not persisted: it would tie trips to IPs that DHCP may
// reassign and store more browsing metadata. The cost is that after a restart a
// pinned app may fail once more.
type handshakeTracker struct {
	mu        sync.Mutex
	failures  map[handshakeKey]*failureRecord
	succeeded map[string]time.Time // client IP -> last completed MITM handshake
	excluded  map[string]bool
	lastPrune time.Time
}

func newHandshakeTracker(portalHost string, portalIPs []net.IP) *handshakeTracker {
	excluded := map[string]bool{
		portalHost:  true,
		"localhost": true,
		"127.0.0.1": true,
	}
	for _, ip := range portalIPs {
		if ip != nil {
			excluded[ip.String()] = true
		}
	}
	return &handshakeTracker{
		failures:  make(map[handshakeKey]*failureRecord),
		succeeded: make(map[string]time.Time),
		excluded:  excluded,
		lastPrune: time.Now(),
	}
}

// isTLSRejection returns whether a handshake failed because the client sent a
// TLS alert, as opposed to the connection being dropped. crypto/tls reports
// received alerts as a net.OpError with Op "remote error".
func isTLSRejection(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "remote error"
}

// RecordFailure records a failed MITM handshake. Returns true if this failure
// tripped the breaker. Excluded hosts (portal) are ignored.
func (t *handshakeTracker) RecordFailure(clientIP, host string, err error) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.excluded[host] {
		return false
	}

	now := time.Now()
	t.prune(now)

	key := handshakeKey{clientIP, host}
	rec, ok := t.failures[key]
	if !ok || rec.stale(now) {
		rec = &failureRecord{firstSeen: now}
		t.failures[key] = rec
	}
	if rec.active(now) {
		return false
	}

	rec.count++
	trippedBefore := !rec.trippedAt.IsZero()
	if isTLSRejection(err) || trippedBefore || rec.count >= handshakeFailureThreshold {
		rec.trippedAt = now
		return true
	}
	return false
}

// IsTripped returns whether a client's connections to a host should skip MITM.
// Excluded hosts (portal) never trip.
func (t *handshakeTracker) IsTripped(clientIP, host string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok := t.failures[handshakeKey{clientIP, host}]
	return ok && rec.active(time.Now())
}

// RecordSuccess records a completed MITM handshake. It clears the failure
// count for the host but keeps an active trip: another app on the same device
// may accept our certificate while the pinned one doesn't.
//
// A client's first success suggests the CA was just installed, so its earlier
// trips are cleared. Portal handshakes don't count, because users can click
// through the certificate warning there before installing the CA.
func (t *handshakeTracker) RecordSuccess(clientIP, host string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.excluded[host] {
		return
	}

	now := time.Now()
	t.prune(now)

	last, known := t.succeeded[clientIP]
	t.succeeded[clientIP] = now
	if !known || now.Sub(last) > handshakeClientMemory {
		for key, rec := range t.failures {
			if key.clientIP == clientIP && !rec.trippedAt.IsZero() {
				delete(t.failures, key)
			}
		}
	}

	key := handshakeKey{clientIP, host}
	if rec, ok := t.failures[key]; ok && !rec.active(now) {
		delete(t.failures, key)
	}
}

// prune drops stale records and inactive clients, at most once per handshakePruneInterval.
// The caller must hold t.mu.
func (t *handshakeTracker) prune(now time.Time) {
	if now.Sub(t.lastPrune) < handshakePruneInterval {
		return
	}
	t.lastPrune = now
	for key, rec := range t.failures {
		if rec.stale(now) {
			delete(t.failures, key)
		}
	}
	for clientIP, last := range t.succeeded {
		if now.Sub(last) > handshakeClientMemory {
			delete(t.succeeded, clientIP)
		}
	}
}
