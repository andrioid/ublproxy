package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

func subscriptionTestStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "subscriptions.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, id := range []string{"alice", "bob"} {
		if err := db.SaveCredential(id, []byte(id)); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// RULE-02, REL-02: refresh retains failed downloads and unrelated cached lists.
func TestRefreshSubscriptionsScopedAndResilient(t *testing.T) {
	db := subscriptionTestStore(t)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/failed" {
			http.Error(w, "offline", 503)
			return
		}
		if r.URL.Path != "/fresh" {
			t.Errorf("unexpected refresh: %s", r.URL.Path)
		}
		w.Write([]byte("||new.example^\n"))
	}))
	defer server.Close()
	for _, path := range []string{"/fresh", "/failed", "/disabled", "/bob", "/baseline"} {
		url := server.URL + path
		if err := db.SetCachedBlocklist(url, []byte("||old.example^\n")); err != nil {
			t.Fatal(err)
		}
		if path == "/baseline" {
			continue
		}
		owner := "alice"
		if path == "/bob" {
			owner = "bob"
		}
		sub, err := db.CreateSubscription(owner, url, "")
		if err != nil {
			t.Fatal(err)
		}
		if path == "/disabled" {
			if err := db.SetSubscriptionEnabled(sub.ID, owner, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	p := &proxyHandler{store: db}
	bob := p.getUserRules("bob")
	a := &apiHandler{store: db, onRulesChanged: p.invalidateUserRules}
	w := httptest.NewRecorder()
	a.handleRefreshSubscriptions(w, httptest.NewRequest("POST", "/api/subscriptions/refresh", nil), &store.Session{CredentialID: "alice"})
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/fresh", "/failed", "/disabled", "/bob", "/baseline"} {
		cached, err := db.GetCachedBlocklist(server.URL + path)
		if err != nil || cached == nil {
			t.Errorf("cache lost for %s: %v", path, err)
			continue
		}
		want := "||old.example^\n"
		if path == "/fresh" {
			want = "||new.example^\n"
		}
		if string(cached.Content) != want {
			t.Errorf("%s: got %q want %q", path, cached.Content, want)
		}
	}
	if requests.Load() != 2 {
		t.Errorf("downloads = %d, want 2", requests.Load())
	}
	if p.getUserRules("bob") != bob {
		t.Error("other user's memory cache evicted")
	}
	if !p.getUserRules("alice").IsHostBlocked("old.example") {
		t.Error("failed list's last good rules lost")
	}
}

// RULE-05, PERF-02: an edit during a download applies without delaying another user.
func TestUserRulesChangeDuringSlowDownload(t *testing.T) {
	db := subscriptionTestStore(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.Write([]byte("||slow.example^\n"))
	}))
	defer server.Close()
	defer unblock()
	if _, err := db.CreateSubscription("alice", server.URL, ""); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db}
	done := make(chan *blocklist.RuleSet, 1)
	go func() { done <- p.getUserRules("alice") }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("download never started")
	}
	if err := db.SetCachedBlocklist("https://new.example/list", []byte("||added.example^\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateSubscription("alice", "https://new.example/list", ""); err != nil {
		t.Fatal(err)
	}
	p.invalidateUserRules("alice")
	other := make(chan struct{})
	go func() { p.getUserRules("bob"); close(other) }()
	select {
	case <-other:
	case <-time.After(time.Second):
		t.Fatal("another user blocked behind slow download")
	}
	unblock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("load never completed")
	}
	if !p.getUserRules("alice").IsHostBlocked("added.example") {
		t.Fatal("subscription added during download was hidden by stale load")
	}
}

// RULE-05: mutation responses must invalidate before the next request can run.
func TestTriggerReloadCompletesInvalidation(t *testing.T) {
	var called atomic.Bool
	a := &apiHandler{onRulesChanged: func(string) { called.Store(true) }}
	a.triggerReload("alice")
	if !called.Load() {
		t.Fatal("invalidation still pending after triggerReload returned")
	}
}

// RULE-05, REL-02: an older lazy download cannot overwrite a completed refresh.
func TestRefreshWinsOverSlowInFlightDownload(t *testing.T) {
	db := subscriptionTestStore(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(started)
			<-release
			w.Write([]byte("||old.example^\n"))
			return
		}
		w.Write([]byte("||new.example^\n"))
	}))
	defer server.Close()
	defer unblock()
	if _, err := db.CreateSubscription("alice", server.URL, ""); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db}
	done := make(chan struct{})
	go func() { p.getUserRules("alice"); close(done) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("download never started")
	}
	a := &apiHandler{store: db, onRulesChanged: p.invalidateUserRules}
	w := httptest.NewRecorder()
	a.handleRefreshSubscriptions(w, httptest.NewRequest("POST", "/api/subscriptions/refresh", nil), &store.Session{CredentialID: "alice"})
	if w.Code != 200 {
		t.Fatalf("refresh status %d", w.Code)
	}
	unblock()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("load never completed")
	}
	rs := p.getUserRules("alice")
	if !rs.IsHostBlocked("new.example") || rs.IsHostBlocked("old.example") {
		t.Fatal("slow download overwrote refreshed rules")
	}
}

// RULE-02: cleanup follows the personal list and the owner's exceptions.
func TestPersonalRemoveParamSubscription(t *testing.T) {
	db := subscriptionTestStore(t)
	list := filepath.Join(t.TempDir(), "list.txt")
	if _, err := db.CreateSubscription("alice", list, "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateRule("alice", "@@||shop.test^$removeparam=gclid", ""); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db, sessions: newSessionMap()}
	p.sessions.Set("owner", sessionEntry{CredentialID: "alice"})
	ctx := blocklist.MatchContext{ResourceType: blocklist.ResourceDocument, Method: "GET"}
	const raw = "https://shop.test/?gclid=keep&utm_source=drop&fbclid=keep"
	check := func(client, want string) {
		t.Helper()
		if got := p.applyRemoveParams(client, raw, ctx); got != want {
			t.Errorf("%s got %s, want %s", client, got, want)
		}
	}
	check("owner", raw)
	if _, ok := p.userRulesRetryAfter["alice"]; ok {
		t.Fatal("unavailable source scheduled a blocking retry during browsing")
	}
	if err := os.WriteFile(list, []byte("$removeparam=utm_source\n$removeparam=gclid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("owner", raw)
	p.invalidateUserRules("alice")
	check("owner", "https://shop.test/?gclid=keep&fbclid=keep")
	check("guest", raw)
	if _, ok := p.userRulesRetryAfter["alice"]; ok {
		t.Error("retry still pending")
	}
}

func TestPersonalRulesRetryAfterReadError(t *testing.T) {
	db := subscriptionTestStore(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db}
	p.getUserRules("alice")
	if _, ok := p.userRulesRetryAfter["alice"]; !ok {
		t.Fatal("failed rule read cached indefinitely")
	}
	p.store = subscriptionTestStore(t)
	if _, err := p.store.CreateRule("alice", "$removeparam=utm_source", ""); err != nil {
		t.Fatal(err)
	}
	p.userRulesRetryAfter["alice"] = time.Now().Add(-time.Second)
	rs := p.getUserRules("alice")
	if got := rs.ApplyRemoveParams("https://shop.test/?utm_source=x", blocklist.MatchContext{}); got != "https://shop.test/" {
		t.Errorf("personal rule did not recover: %s", got)
	}
}
