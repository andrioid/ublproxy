package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func TestNetworkPortalUsesSharedSessionError(t *testing.T) {
	r := httptest.NewRecorder()
	(&proxyHandler{}).handlePortalNetwork(r, httptest.NewRequest("GET", "/network", nil))
	if !strings.Contains(r.Body.String(), `id="session-error"`) || !strings.Contains(r.Body.String(), `id="nav-menu"`) {
		t.Fatal("network page omitted shared session recovery or Menu")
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
	// Browsing a source must expose original text, with bounded results.
	request := httptest.NewRequest("GET", "/api/network/entries?source="+source, nil)
	response := httptest.NewRecorder()
	a.routeNetwork(response, request, "/network/entries", &store.Session{CredentialID: "administrator"})
	if response.Code != 200 || !strings.Contains(response.Body.String(), "0.0.0.0 ads.example # list") {
		t.Fatalf("source entries=%d %s", response.Code, response.Body.String())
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

func TestNetworkActivityCanPauseCustomRule(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	a.network = p
	p.activityLog = NewActivityLog(10)
	a.activityLog = p.activityLog
	state, _ := a.store.NetworkState()
	state.Rules = []store.NetworkRule{{ID: "custom", Rule: "||ads.example^", Enabled: true}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "rule.create"); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	p.handleHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://ads.example/ad.js", nil))
	r := doRequest(t, a, "POST", "/api/network/draft", map[string]any{"entryId": 1, "scope": "network", "action": "disable", "source": "custom:custom", "text": "||ads.example^"}, admin)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"customRuleId":"custom"`) {
		t.Fatalf("custom draft=%d %s", r.Code, r.Body.String())
	}
}

func TestNetworkAllowedRequestHasActivityActionTarget(t *testing.T) {
	env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("content")) }), nil)
	env.handler.activityLog = NewActivityLog(10)
	response, err := env.httpClient(t).Get(env.httpURL + "/content?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	entries := env.handler.activityLog.Recent(10)
	for _, entry := range entries {
		if entry.Type == ActivityAllowed && strings.Contains(entry.URL, "/content") && entry.ID != 0 {
			return
		}
	}
	t.Fatalf("no allowed activity action target: %+v", entries)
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

// NET-04, NET-05: a manual failure is audited and must not silently retry
// outside the audited refresh while rebuilding from its last-good cache.
func TestNetworkRefreshDoesNotRetryFailedDownload(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	a.network = p
	state, _ := a.store.NetworkState()
	state.Subscriptions = []store.NetworkSubscription{{ID: "failing", URL: "https://lists.example/list", Enabled: true}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "subscription.create"); err != nil {
		t.Fatal(err)
	}
	p.networkSnapshot.Store(&networkSnapshot{rules: decisionRules("||last-good.example^"), revision: 1, content: map[string][]byte{"https://lists.example/list": []byte("||last-good.example^")}})
	var requests atomic.Int32
	p.networkClient = &http.Client{Transport: networkTransport(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("offline"))}, nil
	})}
	r := doRequest(t, a, "POST", "/api/network/subscriptions/refresh", map[string]any{"revision": 1}, admin)
	if r.Code != 502 || requests.Load() != 1 {
		t.Fatalf("status=%d requests=%d body=%s", r.Code, requests.Load(), r.Body.String())
	}
	if !p.shouldBlockHost("guest", "last-good.example") {
		t.Fatal("cached fallback lost")
	}
	status := doRequest(t, a, "GET", "/api/network", nil, admin)
	if !strings.Contains(status.Body.String(), `"lastRefresh"`) || !strings.Contains(status.Body.String(), `"status":"failed"`) {
		t.Fatalf("manual failure status lost: %s", status.Body.String())
	}
}

// NET-02, NET-03: a paused reference still owns its exclusions. Removing the
// last reference clears them atomically, while the history remains restorable.
func TestNetworkSourceRemovalAndMissingEntries(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	a.network = p
	t.Cleanup(p.networkBuilds.Wait)
	url := "https://lists.example/list"
	if err := a.store.SetCachedBlocklist("network-public:"+url, []byte("||current.example^")); err != nil {
		t.Fatal(err)
	}
	state, _ := a.store.NetworkState()
	state.Subscriptions = []store.NetworkSubscription{{ID: "source", URL: url, Enabled: true}}
	state.Exclusions = []store.NetworkExclusion{{Source: url, Rule: "||missing.example^"}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "entry.disable"); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	r := doRequest(t, a, "GET", "/api/network", nil, admin)
	if !strings.Contains(r.Body.String(), `"missing":["||missing.example^"]`) {
		t.Fatalf("missing status=%s", r.Body.String())
	}
	r = doRequest(t, a, "PATCH", "/api/network/subscriptions/source", map[string]any{"revision": 1, "enabled": false}, admin)
	if r.Code != 200 {
		t.Fatalf("pause=%d %s", r.Code, r.Body.String())
	}
	p.networkBuilds.Wait()
	state, _ = a.store.NetworkState()
	if len(state.Exclusions) != 1 {
		t.Fatal("pause cleared exclusion")
	}
	r = doRequest(t, a, "DELETE", "/api/network/subscriptions/source", map[string]any{"revision": 2}, admin)
	if r.Code != 200 {
		t.Fatalf("remove=%d %s", r.Code, r.Body.String())
	}
	p.networkBuilds.Wait()
	state, _ = a.store.NetworkState()
	history, _ := a.store.NetworkHistory(0, 100)
	if len(state.Exclusions) != 0 || len(history) != 3 || !strings.Contains(history[0].Before, "missing.example") {
		t.Fatalf("state=%+v history=%+v", state, history)
	}
}

func TestNetworkExclusionRetainedUntilLastSourceCopyRemoved(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	a.network = p
	t.Cleanup(p.networkBuilds.Wait)
	url := "https://lists.example/list"
	p.blocklistSources = []string{url}
	if err := a.store.SetCachedBlocklist(url, []byte("||ads.example^")); err != nil {
		t.Fatal(err)
	}
	state, _ := a.store.NetworkState()
	state.Subscriptions = []store.NetworkSubscription{{ID: "duplicate", URL: url, Enabled: true}}
	state.Exclusions = []store.NetworkExclusion{{Source: url, Rule: "||ads.example^"}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "entry.disable"); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	r := doRequest(t, a, "DELETE", "/api/network/subscriptions/duplicate", map[string]any{"revision": 1}, admin)
	if r.Code != 200 {
		t.Fatalf("delete duplicate=%d %s", r.Code, r.Body.String())
	}
	p.networkBuilds.Wait()
	state, _ = a.store.NetworkState()
	if len(state.Exclusions) != 1 || p.shouldBlockHost("guest", "ads.example") {
		t.Fatal("remaining deployment reference lost its exclusion")
	}
	p.blocklistSources = nil
	p.reloadBaseline()
	state, _ = a.store.NetworkState()
	history, _ := a.store.NetworkHistory(0, 100)
	if len(state.Exclusions) != 0 || history[0].Actor != "deployment" {
		t.Fatalf("last source removal state=%+v history=%+v", state, history)
	}
}
