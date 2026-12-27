package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

// A clean checkout has no gitignored tmp directory. Create it before
// allocating test databases, keeping all artifacts inside the project.
func setupMemoryTempDir(t *testing.T) string {
	t.Helper()
	if err := os.MkdirAll("tmp", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("tmp", "setup-memory-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

// ONB-04, SEC-06: restarting and connectivity probes never renew setup
// memory, and it cannot supply a session, privileges or filtering exemptions.
func TestSetupMemoryRestartExpiryIsolation(t *testing.T) {
	dir := setupMemoryTempDir(t)
	path := filepath.Join(dir, "proxy.db")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	open := func() *store.Store {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	db := open()
	tracker, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tracker.markTrusted("192.0.2.1")
	flushSetupMemory(t, tracker)
	db.Close()
	now = now.Add(23 * time.Hour)
	db = open()
	defer db.Close()
	tracker, err = loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if !tracker.isTrusted("192.0.2.1") || tracker.isTrusted("192.0.2.2") {
		t.Fatal("restart lost record or leaked to another IP")
	}
	env := startTransparentHTTPTestEnv(t)
	env.proxy.store = db
	rs := blocklist.NewRuleSet()
	rs.AddRule("||captive.apple.com^")
	env.proxy.baselineRules.Store(rs)
	h := &transparentHTTPHandler{proxy: env.proxy, trustTracker: tracker, portalHost: "proxy.local"}
	probe := func(ip string) int {
		r := httptest.NewRequest("GET", "/hotspot-detect.html", nil)
		r.Host = "captive.apple.com"
		r.RemoteAddr = ip + ":1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := probe("192.0.2.1"); got != http.StatusNoContent {
		t.Errorf("remembered IP bypassed filtering: %d", got)
	}
	if env.proxy.credentialForIP("192.0.2.1") != "" {
		t.Error("setup memory granted a session")
	}
	if got := probe("192.0.2.2"); got != http.StatusFound {
		t.Errorf("other IP skipped setup: %d", got)
	}
	now = now.Add(time.Hour)
	if got := probe("192.0.2.1"); got != http.StatusFound {
		t.Errorf("probe/restart extended expiry: %d", got)
	}
	records, err := db.LoadSetupSuccesses(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Error("stale records not removed")
	}
	tracker.markTrusted("192.0.2.1")
	if !tracker.isTrusted("192.0.2.1") {
		t.Error("fresh HTTPS success should renew memory")
	}
}

// Only intercepted success can write or renew setup memory. Portal TLS and
// rejected MITM handshakes must not suppress a new device's setup prompt.
func TestSetupMemoryTLSOnly(t *testing.T) {
	dir := setupMemoryTempDir(t)
	db, err := store.Open(filepath.Join(dir, "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	env := startTransparentTestEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), nil)
	env.trustTracker, err = loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.1"
	if err := env.connectAs(t, ip, env.portalHost, env.caPool); err != nil {
		t.Fatal(err)
	}
	if env.trustTracker.isTrusted(ip) {
		t.Error("portal TLS wrote setup memory")
	}
	if err := env.connectAs(t, ip, "rejected.test", env.upstreamPool); err == nil {
		t.Fatal("expected certificate rejection")
	}
	if env.trustTracker.isTrusted(ip) {
		t.Error("rejected MITM wrote setup memory")
	}
	if err := env.connectAs(t, ip, "success.test", env.caPool); err != nil {
		t.Fatal(err)
	}
	flushSetupMemory(t, env.trustTracker)
	restored, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if !restored.isTrusted(ip) {
		t.Fatal("successful MITM was not persisted")
	}
	api := newAPIHandler(db, testAPIConfig, newSessionMap())
	for _, path := range []string{"/api/rules", "/api/users"} {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = ip + ":1234"
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("setup memory granted access to %s: %d", path, w.Code)
		}
	}
	now = now.Add(24 * time.Hour)
	expired, err := loadCATrustTracker(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if expired.isTrusted(ip) {
		t.Error("restart retained expired setup memory")
	}
}

func flushSetupMemory(t *testing.T, tracker *caTrustTracker) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tracker.flush(ctx); err != nil {
		t.Fatal(err)
	}
}
