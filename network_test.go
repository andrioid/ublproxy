package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"ublproxy/internal/blocklist"

	"ublproxy/internal/store"
)

func networkTestAPI(t *testing.T) (*apiHandler, string, string) {
	t.Helper()
	if err := os.MkdirAll("tmp", 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("tmp", "network-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s, err := store.Open(filepath.Join(dir, "network.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.SaveCredential("administrator", []byte("key")); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCredential("ordinary", []byte("key")); err != nil {
		t.Fatal(err)
	}
	admin, err := s.CreateSession("administrator")
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.CreateSession("ordinary")
	if err != nil {
		t.Fatal(err)
	}
	return newAPIHandler(s, testAPIConfig, newSessionMap()), admin.Token, user.Token
}

// NET-01, SEC-04: network settings are shared by admins, not personal APIs.
func TestNetworkAuthorization(t *testing.T) {
	a, admin, ordinary := networkTestAPI(t)
	for _, tc := range []struct {
		token  string
		status int
	}{{"", 401}, {ordinary, 403}, {admin, 200}} {
		r := doRequest(t, a, "GET", "/api/network", nil, tc.token)
		if r.Code != tc.status {
			t.Errorf("GET network status=%d want %d: %s", r.Code, tc.status, r.Body.String())
		}
	}
}

// NET-01, NET-02, NET-04: network changes do not become personal settings,
// stale edits fail, and history contains both values and the actual actor.
func TestNetworkRuleLifecycle(t *testing.T) {
	a, admin, ordinary := networkTestAPI(t)
	create := map[string]any{"revision": 0, "rule": "||ads.example^", "enabled": true}
	if r := doRequest(t, a, "POST", "/api/network/rules", create, ordinary); r.Code != 403 {
		t.Fatalf("ordinary mutation=%d", r.Code)
	}
	r := doRequest(t, a, "POST", "/api/network/rules", create, admin)
	if r.Code != 201 {
		t.Fatalf("create=%d %s", r.Code, r.Body.String())
	}
	var state store.NetworkState
	decodeJSON(t, r, &state)
	if state.Revision != 1 || len(state.Rules) != 1 {
		t.Fatalf("state=%+v", state)
	}
	id := state.Rules[0].ID
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+id, map[string]any{"revision": 0, "enabled": false}, admin)
	if r.Code != 409 {
		t.Fatalf("stale=%d %s", r.Code, r.Body.String())
	}
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+id, map[string]any{"revision": 1, "rule": "@@||bank.example^", "enabled": false}, admin)
	if r.Code != 200 {
		t.Fatalf("edit=%d %s", r.Code, r.Body.String())
	}
	decodeJSON(t, r, &state)
	if state.Rules[0].Rule != "@@||bank.example^" || state.Rules[0].Enabled {
		t.Fatalf("edited=%+v", state)
	}
	r = doRequest(t, a, "GET", "/api/rules", nil, admin)
	var personal []json.RawMessage
	decodeJSON(t, r, &personal)
	if len(personal) != 0 {
		t.Fatal("network leaked into personal settings")
	}
	r = doRequest(t, a, "DELETE", "/api/network/rules/"+id, map[string]any{"revision": 2}, admin)
	if r.Code != 200 {
		t.Fatalf("delete=%d %s", r.Code, r.Body.String())
	}
	r = doRequest(t, a, "GET", "/api/network/history", nil, admin)
	var history []store.NetworkChange
	decodeJSON(t, r, &history)
	if len(history) != 3 || history[0].Actor != "administrator" || history[0].Before == history[0].After {
		t.Fatalf("history=%+v", history)
	}
	if r := doRequest(t, a, "GET", "/api/network/history", nil, ordinary); r.Code != 403 {
		t.Fatal("history exposed")
	}
}

// NET-01, NET-03, RULE-04: one network layer serves guests; personal
// exceptions still win and duplicate deployment entries retain original text.
func TestNetworkSnapshotAndExclusions(t *testing.T) {
	a, _, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	a.network = p
	dir, err := os.MkdirTemp("tmp", "network-list-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	source := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(source, []byte("0.0.0.0 ads.example # list\n0.0.0.0 ads.example # list\n||other.example^\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p.blocklistSources = []string{source, source}
	s, _ := a.store.NetworkState()
	s.Rules = append(s.Rules, store.NetworkRule{ID: "custom", Rule: "||custom.example^", Enabled: true})
	if err := a.store.SaveNetworkState("administrator", s.Revision, s, "rule.create"); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	if !p.shouldBlockHost("guest", "ads.example") || !p.shouldBlockHost("guest", "custom.example") {
		t.Fatal("network settings not applied")
	}
	p.sessions.Set("personal", sessionEntry{CredentialID: "personal"})
	p.userRules.Store("personal", decisionRules("@@||custom.example^"))
	if p.shouldBlock("personal", "https://custom.example/a", blocklist.MatchContext{}) {
		t.Fatal("personal exception lost")
	}
	s, _ = a.store.NetworkState()
	s.Exclusions = append(s.Exclusions, store.NetworkExclusion{Source: source, Rule: "0.0.0.0 ads.example # list"})
	if err := a.store.SaveNetworkState("administrator", s.Revision, s, "entry.disable"); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	if p.shouldBlockHost("guest", "sub.ads.example") || !p.shouldBlockHost("guest", "other.example") {
		t.Fatal("exclusion affected wrong entries")
	}
	// An unreadable source retains its previous complete content.
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	if !p.shouldBlockHost("guest", "other.example") {
		t.Fatal("last good file snapshot lost")
	}
}

// NET-08, ADM-05: activity must carry the actual source and hosts-file text,
// rather than using a fabricated display pattern as a mutation target.
func TestNetworkActivitySourceIdentity(t *testing.T) {
	a, _, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	dir, err := os.MkdirTemp("tmp", "network-activity-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	source := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(source, []byte("0.0.0.0 ads.example # original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p.blocklistSources = []string{source}
	p.activityLog = NewActivityLog(10)
	p.reloadBaseline()
	p.handleHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://sub.ads.example/ad.js?token=secret", nil))
	entries := p.activityLog.Recent(1)
	if len(entries) != 1 {
		t.Fatalf("activity=%+v", entries)
	}
	b, _ := json.Marshal(entries[0])
	if !strings.Contains(string(b), `"text":"0.0.0.0 ads.example # original"`) || !strings.Contains(string(b), `"scope":"network"`) {
		t.Fatalf("identity missing: %s", b)
	}
}

// NET-08: drafts require scope, omit query secrets, and never save themselves.
func TestNetworkActivityDraftReview(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	a.activityLog = NewActivityLog(10)
	a.activityLog.Add(ActivityEntry{Type: ActivityAllowed, URL: "https://example.com/ad.js?token=secret&email=private", Host: "example.com"})
	r := doRequest(t, a, "POST", "/api/network/draft", map[string]any{"entryId": 1, "action": "block"}, admin)
	if r.Code != 400 {
		t.Fatalf("missing scope=%d %s", r.Code, r.Body.String())
	}
	r = doRequest(t, a, "POST", "/api/network/draft", map[string]any{"entryId": 1, "action": "block", "scope": "network"}, admin)
	if r.Code != 200 {
		t.Fatalf("draft=%d %s", r.Code, r.Body.String())
	}
	var draft struct {
		Rule   string
		Effect string
		Scope  string
	}
	decodeJSON(t, r, &draft)
	if strings.Contains(draft.Rule, "secret") || strings.Contains(draft.Rule, "private") || draft.Effect == "" || draft.Scope != "network" {
		t.Fatalf("draft=%+v", draft)
	}
	rs := decisionRules(draft.Rule)
	if !rs.ShouldBlock("https://example.com/ad.js?token=another") || rs.ShouldBlock("https://example.com/ad.js/other") || rs.ShouldBlock("https://example.com/other.js") {
		t.Fatalf("draft matches too widely/narrowly: %s", draft.Rule)
	}
	state, _ := a.store.NetworkState()
	history, _ := a.store.NetworkHistory(0, 100)
	if len(state.Rules) != 0 || len(history) != 0 {
		t.Fatal("draft saved without review")
	}
}

type networkTransport func(*http.Request) (*http.Response, error)

func (f networkTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// NET-05: a slow rebuild may neither hold traffic nor resurrect a subscription
// removed while its download was in flight. Personal snapshots remain loaded.
func TestNetworkSlowRebuildCannotReviveSubscription(t *testing.T) {
	a, _, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	state, _ := a.store.NetworkState()
	state.Subscriptions = []store.NetworkSubscription{{ID: "slow", URL: "https://lists.example/list", Enabled: true}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "subscription.create"); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	p.networkClient = &http.Client{Transport: networkTransport(func(*http.Request) (*http.Response, error) {
		close(started)
		<-release
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("||old.example^"))}, nil
	})}
	p.userRules.Store("owner", decisionRules("||personal.example^"))
	personal, _ := p.userRules.Load("owner")
	go func() { p.reloadBaseline(); close(done) }()
	<-started
	state, _ = a.store.NetworkState()
	state.Subscriptions = nil
	state.Rules = []store.NetworkRule{{ID: "new", Rule: "||new.example^", Enabled: true}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "subscription.delete"); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	if !p.shouldBlockHost("guest", "new.example") {
		t.Fatal("traffic stalled behind old download")
	}
	close(release)
	<-done
	if p.shouldBlockHost("guest", "old.example") || !p.shouldBlockHost("guest", "new.example") {
		t.Fatal("older rebuild replaced newer state")
	}
	if got, _ := p.userRules.Load("owner"); got != personal {
		t.Fatal("personal snapshot invalidated")
	}
}
