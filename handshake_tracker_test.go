package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

const (
	phone      = "192.0.2.1"
	laptop     = "192.0.2.2"
	pinnedHost = "pinned.example.com"
)

var (
	// crypto/tls reports an alert sent by the peer in this form.
	errRejected = &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}
	errDropped  = io.EOF
)

// age moves a record's timestamps into the past.
func (t *handshakeTracker) age(clientIP, host string, d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := t.failures[handshakeKey{clientIP, host}]
	rec.firstSeen = rec.firstSeen.Add(-d)
	if !rec.trippedAt.IsZero() {
		rec.trippedAt = rec.trippedAt.Add(-d)
	}
}

func TestRejectionTripsImmediately(t *testing.T) {
	for name, err := range map[string]error{
		"alert":         errRejected,
		"wrapped alert": fmt.Errorf("handshake: %w", errRejected),
	} {
		t.Run(name, func(t *testing.T) {
			tr := newHandshakeTracker("portal.local", nil)
			if !tr.RecordFailure(phone, pinnedHost, err) {
				t.Error("RecordFailure should report the trip")
			}
			if !tr.IsTripped(phone, pinnedHost) {
				t.Error("one rejection should trip")
			}
		})
	}
}

func TestDroppedConnectionsNeedThreeFailures(t *testing.T) {
	for name, err := range map[string]error{
		"eof":     errDropped,
		"timeout": &net.OpError{Op: "read", Err: errors.New("i/o timeout")},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newHandshakeTracker("portal.local", nil)
			tr.RecordFailure(phone, pinnedHost, err)
			tr.RecordFailure(phone, pinnedHost, err)
			if tr.IsTripped(phone, pinnedHost) {
				t.Fatal("two drops should not trip")
			}
			if !tr.RecordFailure(phone, pinnedHost, err) || !tr.IsTripped(phone, pinnedHost) {
				t.Error("the third drop should trip")
			}
		})
	}
}

func TestDropsOutsideWindowDoNotAccumulate(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordFailure(phone, pinnedHost, errDropped)
	tr.RecordFailure(phone, pinnedHost, errDropped)
	tr.age(phone, pinnedHost, handshakeFailureWindow+time.Second)
	tr.RecordFailure(phone, pinnedHost, errDropped)

	if tr.IsTripped(phone, pinnedHost) {
		t.Error("drops from an earlier window should not count")
	}
}

func TestTripIsLimitedToClientAndHost(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordFailure(phone, pinnedHost, errRejected)

	if tr.IsTripped(laptop, pinnedHost) {
		t.Error("a trip should not affect other clients")
	}
	if tr.IsTripped(phone, "other.example.com") {
		t.Error("a trip should not affect other hosts")
	}
}

func TestSuccessClearsCountButKeepsActiveTrip(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordSuccess(phone, "other.example.com") // client already trusts the CA

	tr.RecordFailure(phone, pinnedHost, errDropped)
	tr.RecordFailure(phone, pinnedHost, errDropped)
	tr.RecordSuccess(phone, pinnedHost)
	tr.RecordFailure(phone, pinnedHost, errDropped)
	if tr.IsTripped(phone, pinnedHost) {
		t.Error("success should reset the failure count")
	}

	tr.RecordFailure(phone, pinnedHost, errRejected)
	tr.RecordSuccess(phone, pinnedHost)
	if !tr.IsTripped(phone, pinnedHost) {
		t.Error("success should not undo an active trip")
	}
}

func TestFirstSuccessClearsTripsFromBeforeCAInstall(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordFailure(phone, "a.example.com", errRejected)
	tr.RecordFailure(phone, "b.example.com", errRejected)
	tr.RecordFailure(laptop, "a.example.com", errRejected)

	tr.RecordSuccess(phone, "c.example.com")

	if tr.IsTripped(phone, "a.example.com") || tr.IsTripped(phone, "b.example.com") {
		t.Error("the client's first success should clear its trips")
	}
	if !tr.IsTripped(laptop, "a.example.com") {
		t.Error("another client's trip should remain")
	}

	tr.RecordFailure(phone, "a.example.com", errRejected)
	tr.RecordSuccess(phone, "c.example.com")
	if !tr.IsTripped(phone, "a.example.com") {
		t.Error("later successes should not clear trips")
	}
}

func TestFirstSuccessKeepsOtherHostsFailureCounts(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	for _, host := range []string{pinnedHost, "ok.example.com"} {
		tr.RecordFailure(phone, host, errDropped)
		tr.RecordFailure(phone, host, errDropped)
	}
	tr.RecordSuccess(phone, "ok.example.com")

	if !tr.RecordFailure(phone, pinnedHost, errDropped) {
		t.Error("the third drop should trip despite a success on another host")
	}
	if tr.RecordFailure(phone, "ok.example.com", errDropped) {
		t.Error("success should reset the count for its own host")
	}
}

func TestInactiveClientsAreForgotten(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordSuccess(phone, "ok.example.com")
	tr.RecordSuccess(laptop, "ok.example.com")
	tr.succeeded[phone] = time.Now().Add(-handshakeClientMemory - time.Second)

	// The address may now belong to a device that just installed the CA.
	tr.RecordFailure(phone, pinnedHost, errRejected)
	tr.RecordSuccess(phone, "ok.example.com")
	if tr.IsTripped(phone, pinnedHost) {
		t.Error("the first success after inactivity should clear trips")
	}

	tr.succeeded[phone] = time.Now().Add(-handshakeClientMemory - time.Second)
	tr.lastPrune = time.Now().Add(-handshakePruneInterval - time.Second)
	tr.RecordSuccess(laptop, "ok.example.com")
	if _, ok := tr.succeeded[phone]; ok {
		t.Error("inactive client should be pruned")
	}
	if _, ok := tr.succeeded[laptop]; !ok {
		t.Error("active client should be kept")
	}
}

// A browser user can click through the portal's certificate warning, so
// reaching the portal doesn't show that the CA is installed.
func TestPortalSuccessDoesNotClearTrips(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordFailure(phone, pinnedHost, errRejected)
	tr.RecordSuccess(phone, "portal.local")

	if !tr.IsTripped(phone, pinnedHost) {
		t.Error("a portal handshake should not clear trips")
	}
}

func TestExpiredTrip(t *testing.T) {
	expired := func() *handshakeTracker {
		tr := newHandshakeTracker("portal.local", nil)
		tr.RecordSuccess(phone, "other.example.com")
		tr.RecordFailure(phone, pinnedHost, errRejected)
		tr.age(phone, pinnedHost, handshakeTrippedTTL+time.Second)
		return tr
	}

	t.Run("is intercepted again", func(t *testing.T) {
		if expired().IsTripped(phone, pinnedHost) {
			t.Error("trip should expire")
		}
	})
	t.Run("re-trips on one drop", func(t *testing.T) {
		tr := expired()
		if !tr.RecordFailure(phone, pinnedHost, errDropped) || !tr.IsTripped(phone, pinnedHost) {
			t.Error("one failure of any kind should re-trip")
		}
	})
	t.Run("is forgotten after success", func(t *testing.T) {
		tr := expired()
		tr.RecordSuccess(phone, pinnedHost)
		tr.RecordFailure(phone, pinnedHost, errDropped)
		if tr.IsTripped(phone, pinnedHost) {
			t.Error("success should clear an expired trip")
		}
	})
	t.Run("is forgotten after the memory period", func(t *testing.T) {
		tr := expired()
		tr.age(phone, pinnedHost, handshakeTrippedMemory)
		tr.RecordFailure(phone, pinnedHost, errDropped)
		if tr.IsTripped(phone, pinnedHost) {
			t.Error("an old trip should not cause a re-trip")
		}
	})
}

func TestStaleRecordsArePruned(t *testing.T) {
	tr := newHandshakeTracker("portal.local", nil)
	tr.RecordFailure(phone, "dropped.example.com", errDropped)
	tr.RecordFailure(phone, "old-trip.example.com", errRejected)
	tr.RecordFailure(phone, "active-trip.example.com", errRejected)
	tr.age(phone, "dropped.example.com", handshakeFailureWindow+time.Second)
	tr.age(phone, "old-trip.example.com", handshakeTrippedMemory+time.Second)

	tr.lastPrune = time.Now().Add(-handshakePruneInterval - time.Second)
	tr.RecordFailure(phone, "new.example.com", errDropped)

	if len(tr.failures) != 2 {
		t.Errorf("got %d records, want the active trip and the new failure", len(tr.failures))
	}
	if !tr.IsTripped(phone, "active-trip.example.com") {
		t.Error("active trip should survive pruning")
	}
}

func TestPortalNeverTrips(t *testing.T) {
	tr := newHandshakeTracker("portal.local", []net.IP{net.ParseIP("192.168.1.100")})
	for _, host := range []string{"portal.local", "192.168.1.100", "localhost"} {
		if tr.RecordFailure(phone, host, errRejected) || tr.IsTripped(phone, host) {
			t.Errorf("%s should never trip", host)
		}
	}
}
