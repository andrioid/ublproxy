package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

type refreshTestResponse struct {
	Status     string `json:"status"`
	Refreshed  int    `json:"refreshed"`
	Failed     int    `json:"failed"`
	Superseded int    `json:"superseded"`
	Results    []struct {
		URL            string `json:"url"`
		Status         string `json:"status"`
		CachedFallback bool   `json:"cachedFallback"`
		Error          string `json:"error"`
	} `json:"results"`
}

func runTestRefresh(a *apiHandler, owner string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.handleRefreshSubscriptions(w, httptest.NewRequest("POST", "/api/subscriptions/refresh", nil), &store.Session{CredentialID: owner})
	return w
}

// RULE-05, PERF-02: latest-started explicit refresh wins without blocking
// another user's different URL while the older response is paused.
func TestExplicitRefreshNewestStartedWins(t *testing.T) {
	db := subscriptionTestStore(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bob" {
			w.Write([]byte("||bob.example^\n"))
			return
		}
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
	if _, err := db.CreateSubscription("bob", server.URL+"/bob", ""); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db}
	a := &apiHandler{store: db, onRulesChanged: p.invalidateUserRules}
	older := make(chan *httptest.ResponseRecorder, 1)
	go func() { older <- runTestRefresh(a, "alice") }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first download never started")
	}
	newer := make(chan *httptest.ResponseRecorder, 1)
	go func() { newer <- runTestRefresh(a, "alice") }()
	select {
	case w := <-newer:
		if w.Code != 200 {
			t.Fatalf("newer refresh status %d", w.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("newer refresh blocked on older download")
	}
	other := make(chan *httptest.ResponseRecorder, 1)
	go func() { other <- runTestRefresh(a, "bob") }()
	select {
	case w := <-other:
		if w.Code != 200 {
			t.Fatalf("other user refresh status %d", w.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("other user blocked")
	}
	unblock()
	var response refreshTestResponse
	select {
	case w := <-older:
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("older refresh did not complete")
	}
	if response.Superseded != 1 || response.Refreshed != 0 {
		t.Errorf("older response = %+v", response)
	}
	rs := p.getUserRules("alice")
	if !rs.IsHostBlocked("new.example") || rs.IsHostBlocked("old.example") {
		t.Fatal("older explicit refresh overwrote newer copy")
	}
}

// REL-02: a successful HTTP response can still be an unusable filter list.
// A valid prefix must never leak when the remainder fails to scan.
func TestInvalidRefreshPreservesLastGoodCopy(t *testing.T) {
	for _, withCache := range []bool{false, true} {
		t.Run(map[bool]string{false: "without_cache", true: "with_cache"}[withCache], func(t *testing.T) {
			db := subscriptionTestStore(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("||partial.example^\n##.partial\n" + strings.Repeat("x", 70000)))
			}))
			defer server.Close()
			if _, err := db.CreateSubscription("alice", server.URL, ""); err != nil {
				t.Fatal(err)
			}
			if withCache {
				if err := db.SetCachedBlocklist(server.URL, []byte("||good.example^\n")); err != nil {
					t.Fatal(err)
				}
			}
			p := &proxyHandler{store: db}
			w := runTestRefresh(&apiHandler{store: db, onRulesChanged: p.invalidateUserRules}, "alice")
			var result refreshTestResponse
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if w.Code != 502 || result.Status != "failed" || result.Failed != 1 || len(result.Results) != 1 {
				t.Errorf("response %d %s", w.Code, w.Body.String())
			} else if result.Results[0].CachedFallback != withCache || result.Results[0].Error == "" {
				t.Errorf("incorrect failure details: %+v", result)
			}
			cached, err := db.GetCachedBlocklist(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if withCache {
				if cached == nil || string(cached.Content) != "||good.example^\n" {
					t.Fatal("last good copy replaced by invalid content")
				}
			} else if cached != nil {
				t.Error("invalid download cached")
			}
			rs := p.getUserRules("alice")
			if rs.IsHostBlocked("partial.example") {
				t.Error("partial rules leaked")
			}
			if withCache && !rs.IsHostBlocked("good.example") {
				t.Error("last good rules not applied")
			}
		})
	}
}

// REL-02: lazy reloads also validate before replacement and before applying
// any prefix to an existing rule set.
func TestInvalidLazyDownloadPreservesLastGoodCopy(t *testing.T) {
	for _, withCache := range []bool{false, true} {
		t.Run(map[bool]string{false: "without_cache", true: "with_cache"}[withCache], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lazy.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("||partial.example^\n##.partial\n" + strings.Repeat("x", 70000)))
			}))
			defer server.Close()
			if withCache {
				if err := db.SetCachedBlocklist(server.URL, []byte("||good.example^\n")); err != nil {
					t.Fatal(err)
				}
				sqlDB, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer sqlDB.Close()
				if _, err := sqlDB.Exec("UPDATE blocklist_cache SET fetched_at = datetime('now','-2 days')"); err != nil {
					t.Fatal(err)
				}
			}
			rs := blocklist.NewRuleSet()
			rs.AddLine("||unrelated.example^")
			err = (&proxyHandler{store: db}).loadBlocklistURL(rs, server.URL)
			if withCache && err != nil {
				t.Errorf("valid fallback not applied: %v", err)
			}
			if !withCache && err == nil {
				t.Error("invalid list without fallback reported success")
			}
			if !rs.IsHostBlocked("unrelated.example") || rs.IsHostBlocked("partial.example") || rs.ElementHidingForDomain("example.com") != nil {
				t.Error("failed download leaked partial rules or damaged existing rules")
			}
			if withCache && !rs.IsHostBlocked("good.example") {
				t.Error("last good rules not applied")
			}
			cached, err := db.GetCachedBlocklist(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if withCache {
				if cached == nil || string(cached.Content) != "||good.example^\n" {
					t.Error("last good copy replaced")
				}
			} else if cached != nil {
				t.Error("invalid lazy download cached")
			}
		})
	}
}

// RULE-02, REL-02: report each list's outcome, including missing fallbacks.
func TestRefreshReportsPartialFailure(t *testing.T) {
	db := subscriptionTestStore(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ok" {
			http.Error(w, "offline", 503)
			return
		}
		w.Write([]byte("||fresh.example^\n"))
	}))
	defer server.Close()
	for _, path := range []string{"/ok", "/cached", "/missing"} {
		if _, err := db.CreateSubscription("alice", server.URL+path, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetCachedBlocklist(server.URL+"/cached", []byte("||cached.example^\n")); err != nil {
		t.Fatal(err)
	}
	w := runTestRefresh(&apiHandler{store: db}, "alice")
	var result refreshTestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || result.Status != "partial" || result.Refreshed != 1 || result.Failed != 2 || len(result.Results) != 3 {
		t.Fatalf("incorrect partial result: %d %s", w.Code, w.Body.String())
	}
	for _, r := range result.Results {
		if strings.HasSuffix(r.URL, "/ok") {
			if r.Status != "refreshed" || r.CachedFallback {
				t.Errorf("incorrect success: %+v", r)
			}
		} else if r.Status != "failed" || r.Error == "" || r.CachedFallback != strings.HasSuffix(r.URL, "/cached") {
			t.Errorf("incorrect fallback: %+v", r)
		}
	}
}

// RULE-05, REL-02: failed newer refreshes retain the last good copy rather
// than allowing an older request to publish its late response.
func TestFailedNewerRefreshDoesNotReviveOlderResponse(t *testing.T) {
	db := subscriptionTestStore(t)
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(started)
			<-release
			w.Write([]byte("||older.example^\n"))
			return
		}
		http.Error(w, "offline", 503)
	}))
	defer server.Close()
	defer unblock()
	if _, err := db.CreateSubscription("alice", server.URL, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetCachedBlocklist(server.URL, []byte("||good.example^\n")); err != nil {
		t.Fatal(err)
	}
	a := &apiHandler{store: db}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- runTestRefresh(a, "alice") }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("download never started")
	}
	w := runTestRefresh(a, "alice")
	if w.Code != 502 {
		t.Fatalf("newer refresh status %d", w.Code)
	}
	unblock()
	select {
	case w = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("older refresh did not complete")
	}
	var response refreshTestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Status != "superseded" || response.Superseded != 1 {
		t.Fatalf("late result: %s", w.Body.String())
	}
	cached, err := db.GetCachedBlocklist(server.URL)
	if err != nil || cached == nil || string(cached.Content) != "||good.example^\n" {
		t.Fatalf("last good copy lost: %+v, %v", cached, err)
	}
}

// REL-02: existing corrupt caches are not advertised or applied as fallbacks.
func TestRefreshRejectsUnusableCachedFallback(t *testing.T) {
	db := subscriptionTestStore(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "offline", 503) }))
	defer server.Close()
	if _, err := db.CreateSubscription("alice", server.URL, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetCachedBlocklist(server.URL, []byte("||partial.example^\n"+strings.Repeat("x", 70000))); err != nil {
		t.Fatal(err)
	}
	w := runTestRefresh(&apiHandler{store: db}, "alice")
	var response refreshTestResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != 502 || len(response.Results) != 1 || response.Results[0].CachedFallback {
		t.Fatalf("unusable fallback advertised: %d %s", w.Code, w.Body.String())
	}
	if (&proxyHandler{store: db}).getUserRules("alice").IsHostBlocked("partial.example") {
		t.Fatal("unusable cached prefix leaked")
	}
}
