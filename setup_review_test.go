package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ublproxy/internal/store"
)

// ONB-04, SEC-06, PERF-04: neither remembering a handshake nor expiring a hint may
// wait for SQLite on a device's traffic path.
func TestSetupMemorySQLiteContention(t *testing.T) {
	for _, expire := range []bool{false, true} {
		t.Run(map[bool]string{false: "handshake", true: "expiry"}[expire], func(t *testing.T) {
			path := filepath.Join(setupMemoryTempDir(t), "lock.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			now := time.Now()
			if expire {
				if err := db.SaveSetupSuccess("192.0.2.1", now.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			tracker, err := loadCATrustTracker(db, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			if expire {
				now = now.Add(2 * time.Hour)
			}
			other, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if _, err := other.Exec("BEGIN IMMEDIATE"); err != nil {
				t.Fatal(err)
			}
			release := time.AfterFunc(300*time.Millisecond, func() { other.Exec("ROLLBACK") })
			defer release.Stop()
			defer other.Exec("ROLLBACK")
			started := time.Now()
			if expire {
				if tracker.isTrusted("192.0.2.1") {
					t.Error("expired hint remained trusted")
				}
			} else {
				tracker.markTrusted("192.0.2.1")
			}
			tracker.isTrusted("192.0.2.2")
			if elapsed := time.Since(started); elapsed > 150*time.Millisecond {
				t.Errorf("traffic waited for SQLite: %s", elapsed)
			}
		})
	}
}

// ONB-01, ONB-02: remote devices must never be told to verify or register
// against their own localhost when they reached the default LAN setup URL.
func TestSetupWizardReachableOrigin(t *testing.T) {
	for _, tc := range []struct {
		name, portal, host, remote string
		transparent, available     bool
	}{
		{"default LAN", "https://localhost:8443", "192.0.2.10:8080", "192.0.2.20:1234", true, false},
		{"configured IP", "https://192.0.2.10:8443", "192.0.2.10:8080", "192.0.2.20:1234", true, false},
		{"configured domain", "https://proxy.local:8443", "proxy.local:8080", "192.0.2.20:1234", true, true},
		{"explicit unchanged", "https://localhost:8443", "192.0.2.10:8080", "192.0.2.20:1234", false, true},
		{"local transparent", "https://localhost:8443", "localhost:8080", "127.0.0.1:1234", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &proxyHandler{transparent: tc.transparent, portalOrigin: tc.portal, httpOrigin: "http://192.0.2.10:8080"}
			r := httptest.NewRequest("GET", "/setup", nil)
			r.Host = tc.host
			r.RemoteAddr = tc.remote
			w := httptest.NewRecorder()
			if tc.transparent {
				(&transparentHTTPHandler{proxy: p, portalHost: "localhost"}).servePortal(w, r)
			} else {
				p.handleSetup(w, r)
			}
			body := strings.ReplaceAll(w.Body.String(), `\/`, `/`)
			if !tc.available {
				for _, bad := range []string{"https://localhost:8443", "fetch(portalURL", `id="portal-link"`, "Checking certificate trust"} {
					if strings.Contains(body, bad) {
						t.Errorf("unreachable wizard contains %q", bad)
					}
				}
				if !strings.Contains(body, "--hostname") {
					t.Error("missing operator hostname guidance")
				}
				if !strings.Contains(body, "not been verified") {
					t.Error("wizard claims verification without a reachable origin")
				}
			} else {
				if !strings.Contains(body, tc.portal) || !strings.Contains(body, "fetch(portalURL") || !strings.Contains(body, `id="portal-link"`) {
					t.Error("reachable wizard lost verification or portal link")
				}
			}
		})
	}
}

// ONB-04: a burst produces one persisted update with the latest handshake's
// exact expiry, and orderly shutdown flushes it before the database closes.
func TestSetupMemoryCoalescesAndFlushesShutdown(t *testing.T) {
	path := filepath.Join(setupMemoryTempDir(t), "coalesce.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Exec(`CREATE TABLE writes (ip TEXT);
 CREATE TRIGGER count_setup_insert AFTER INSERT ON setup_successes BEGIN INSERT INTO writes VALUES (new.ip); END;
 CREATE TRIGGER count_setup_update AFTER UPDATE ON setup_successes BEGIN INSERT INTO writes VALUES (new.ip); END;`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tracker, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		now = now.Add(time.Millisecond)
		tracker.markTrusted("192.0.2.1")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tracker.runPersistence(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var writes int
	if err := other.QueryRow("SELECT count(*) FROM writes").Scan(&writes); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Errorf("1000 handshakes produced %d writes, want 1", writes)
	}
	records, err := db.LoadSetupSuccesses(now)
	if err != nil {
		t.Fatal(err)
	}
	if !records["192.0.2.1"].Equal(now.Add(24 * time.Hour)) {
		t.Error("shutdown changed handshake expiry")
	}
	tracker.markTrusted("192.0.2.2")
	if tracker.isTrusted("192.0.2.2") {
		t.Error("shutdown accepted a late update")
	}
	restored, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	restored.isTrusted("192.0.2.1")
	flushSetupMemory(t, restored)
	if err := other.QueryRow("SELECT count(*) FROM writes").Scan(&writes); err != nil {
		t.Fatal(err)
	}
	if writes != 1 {
		t.Error("restart/probe rewrote or renewed persisted hints")
	}
}

func TestSetupMemoryWriterContentionAndRetry(t *testing.T) {
	path := filepath.Join(setupMemoryTempDir(t), "retry.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	now := time.Now()
	tracker, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tracker.markTrusted("192.0.2.1")
	if _, err := other.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer other.Exec("ROLLBACK")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flushed := make(chan error, 1)
	go func() { flushed <- tracker.flush(ctx) }()
	deadline := time.Now().Add(time.Second)
	for {
		tracker.mu.Lock()
		pending := len(tracker.pending)
		tracker.mu.Unlock()
		if pending == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("writer did not snapshot pending updates")
		}
		time.Sleep(time.Millisecond)
	}
	started := time.Now()
	tracker.mu.Lock()
	now = now.Add(time.Hour)
	tracker.mu.Unlock()
	tracker.markTrusted("192.0.2.1")
	tracker.markTrusted("192.0.2.2")
	if !tracker.isTrusted("192.0.2.2") {
		t.Fatal("new success not available in memory")
	}
	if elapsed := time.Since(started); elapsed > 150*time.Millisecond {
		t.Errorf("database writer blocked traffic: %s", elapsed)
	}
	cancel()
	if _, err := other.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := <-flushed; err == nil {
		t.Fatal("expected canceled flush")
	}
	flushSetupMemory(t, tracker)
	records, err := db.LoadSetupSuccesses(now)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if !records[ip].Equal(now.Add(24 * time.Hour)) {
			t.Errorf("retry lost latest expiry for %s", ip)
		}
	}
}

func TestSetupMemoryBackgroundExpiry(t *testing.T) {
	path := filepath.Join(setupMemoryTempDir(t), "expiry.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SaveSetupSuccess("192.0.2.1", time.Now().Add(100*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	tracker, err := loadCATrustTracker(db, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tracker.runPersistence(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var count int
		if err := other.QueryRow("SELECT count(*) FROM setup_successes").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background worker did not prune idle expired record")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTransparentCanceledStartup(t *testing.T) {
	env := startTransparentHTTPTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runTransparent(ctx, env.proxy, env.proxy.certs, "proxy.local", nil, "127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
}

// A stalled upstream must not prevent shutdown from reaching the setup flush.
func TestTransparentShutdownCancelsUpstream(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	env := startTransparentTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}), nil)
	env.proxy.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, env.upstream.Listener.Addr().String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveTransparentTLSContext(ctx, env.proxyListener, env.proxy, env.certs, env.portalHost, nil, env.trustTracker)
	}()
	conn, err := tls.Dial("tcp", env.proxyListener.Addr().String(), &tls.Config{ServerName: "test.example.com", RootCAs: env.caPool})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := httptest.NewRequest("GET", "https://test.example.com/stalled", nil)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream not reached")
	}
	cancel()
	env.proxyListener.Close()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Error("stalled upstream prevented shutdown")
	}
}

func TestSetupMemoryDelayedFlushKeepsHandshakeExpiry(t *testing.T) {
	db, err := store.Open(filepath.Join(setupMemoryTempDir(t), "delayed.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	tracker, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tracker.markTrusted("192.0.2.1")
	expires := now.Add(24 * time.Hour)
	now = now.Add(23 * time.Hour)
	flushSetupMemory(t, tracker)
	records, err := db.LoadSetupSuccesses(now)
	if err != nil {
		t.Fatal(err)
	}
	if !records["192.0.2.1"].Equal(expires) {
		t.Error("delayed persistence extended the handshake expiry")
	}
	now = expires
	if tracker.isTrusted("192.0.2.1") {
		t.Fatal("delayed write kept expired hint trusted")
	}
	flushSetupMemory(t, tracker)
	records, err = db.LoadSetupSuccesses(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Error("expired delayed batch was retained")
	}
}

func TestSetupMemoryShutdownReportsWriteFailure(t *testing.T) {
	db, err := store.Open(filepath.Join(setupMemoryTempDir(t), "shutdown.db"))
	if err != nil {
		t.Fatal(err)
	}
	tracker, err := loadCATrustTracker(db, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	tracker.markTrusted("192.0.2.1")
	db.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tracker.runPersistence(ctx); err == nil {
		t.Error("shutdown silently lost a failed final flush")
	}
}
