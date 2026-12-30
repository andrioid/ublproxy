package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/miekg/dns"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

// NET-09, ADM-04: allowed traffic cannot consume the existing event buffer or
// retain a path, query, account or client address there.
func TestAllowedTrafficDoesNotEnterActivityBuffer(t *testing.T) {
	env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }), nil)
	env.handler.activityLog = NewActivityLog(1)
	env.handler.activityLog.Add(ActivityEntry{Type: ActivityBlocked, Host: "keep.example"})
	response, err := env.httpClient(t).Get(env.httpURL + "/private?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	entries := env.handler.activityLog.Recent(10)
	if len(entries) != 1 || entries[0].Host != "keep.example" || env.handler.activityLog.Stats()[ActivityBlocked] != 1 {
		t.Fatalf("allowed traffic displaced blocked history: %+v", entries)
	}
}

// NET-10: ignored syntax must not be reported as a successful shared rule.
func TestNetworkRejectsIneffectiveRulesAndConfirmsBroadRules(t *testing.T) {
	for _, rule := range []string{"! comment", "[Adblock Plus 2.0]", "/(/", "||example.com^$replace=x", "example.com##+js(unknown)", strings.Repeat("a", 200000)} {
		t.Run(rule[:min(len(rule), 40)], func(t *testing.T) {
			a, admin, _ := networkTestAPI(t)
			r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": rule}, admin)
			if r.Code != 400 {
				t.Fatalf("invalid entry accepted: %d", r.Code)
			}
		})
	}
	a, admin, _ := networkTestAPI(t)
	r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "*"}, admin)
	if r.Code != 422 || !strings.Contains(r.Body.String(), "requiresBroadConfirmation") {
		t.Fatalf("unconfirmed broad rule=%d %s", r.Code, r.Body.String())
	}
	r = doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "*", "confirmBroad": true}, admin)
	if r.Code != 201 {
		t.Fatalf("confirmed=%d %s", r.Code, r.Body.String())
	}
	var state store.NetworkState
	decodeJSON(t, r, &state)
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+state.Rules[0].ID, map[string]any{"revision": 1, "rule": "/.*/"}, admin)
	if r.Code != 422 {
		t.Fatalf("edit bypassed broad confirmation: %d", r.Code)
	}
}

func TestNetworkOnboardingTerminalAndAtomicSelection(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	r := doRequest(t, a, "PATCH", "/api/network/onboarding", map[string]any{"revision": 0, "onboarding": "skipped"}, admin)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r = doRequest(t, a, "PATCH", "/api/network/onboarding", map[string]any{"revision": 1, "onboarding": "deferred"}, admin)
	if r.Code != 409 {
		t.Fatalf("terminal onboarding reopened: %d", r.Code)
	}
	a, admin, _ = networkTestAPI(t)
	choices := []map[string]string{{"url": "https://one.example/list", "name": "One"}, {"url": "http://127.0.0.1/private", "name": "Bad"}}
	r = doRequest(t, a, "PATCH", "/api/network/onboarding", map[string]any{"revision": 0, "onboarding": "complete", "subscriptions": choices}, admin)
	if r.Code != 400 {
		t.Fatalf("invalid batch=%d %s", r.Code, r.Body.String())
	}
	state, _ := a.store.NetworkState()
	history, _ := a.store.NetworkHistory(0, 100)
	if state.Revision != 0 || len(state.Subscriptions) != 0 || state.Onboarding != "pending" || len(history) != 0 {
		t.Fatal("partial batch committed")
	}
	choices[1]["url"] = "https://two.example/list"
	r = doRequest(t, a, "PATCH", "/api/network/onboarding", map[string]any{"revision": 0, "onboarding": "complete", "subscriptions": choices}, admin)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	decodeJSON(t, r, &state)
	history, _ = a.store.NetworkHistory(0, 100)
	if state.Revision != 1 || len(state.Subscriptions) != 2 || state.Onboarding != "complete" || len(history) != 1 {
		t.Fatalf("not one atomic choice: %+v history=%d", state, len(history))
	}
}

func TestNetworkDraftRawPipeAndHostBlockWarning(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	a.activityLog = NewActivityLog(10)
	a.activityLog.Add(ActivityEntry{Type: ActivityBlocked, URL: "http://example.com/a|b", Host: "example.com", Rule: "||example.com^"})
	r := doRequest(t, a, "POST", "/api/network/draft", map[string]any{"entryId": 1, "scope": "network", "action": "allow"}, admin)
	var draft activityDraft
	decodeJSON(t, r, &draft)
	if !strings.Contains(draft.Effect, "CONNECT") || !strings.Contains(draft.Effect, "DNS") {
		t.Fatalf("host limitation not explained: %s", draft.Effect)
	}
	rs := blocklist.NewRuleSet()
	rs.AddLine(draft.Rule)
	if !rs.MatchesException("http://example.com/a|b", blocklist.MatchContext{}) {
		b, _ := json.Marshal(draft)
		t.Fatalf("draft does not match raw pipe: %s", b)
	}
}

func TestNetworkBroadScopeCreationEditsAndEnable(t *testing.T) {
	for _, rule := range []string{"http", "^", "://", "/./", "|https://", "*$script"} {
		t.Run(rule, func(t *testing.T) {
			a, admin, _ := networkTestAPI(t)
			r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": rule}, admin)
			if r.Code != 422 {
				t.Fatalf("broad pattern=%d %s", r.Code, r.Body.String())
			}
		})
	}
	a, admin, _ := networkTestAPI(t)
	r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "*", "domain": "news.example.com"}, admin)
	if r.Code != 201 {
		t.Fatalf("effective single-site scope=%d %s", r.Code, r.Body.String())
	}
	var state store.NetworkState
	decodeJSON(t, r, &state)
	id := state.Rules[0].ID
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+id, map[string]any{"revision": 1, "domain": ""}, admin)
	if r.Code != 422 {
		t.Fatalf("scope widening bypass=%d", r.Code)
	}
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+id, map[string]any{"revision": 1, "domain": "", "enabled": false}, admin)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+id, map[string]any{"revision": 2, "enabled": true}, admin)
	if r.Code != 422 {
		t.Fatalf("enabling bypass=%d", r.Code)
	}
	for _, rule := range []string{"||*", "||example.com^$replace=x"} {
		r = doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 2, "rule": rule, "confirmBroad": true}, admin)
		if r.Code != 400 {
			t.Fatalf("invalid confirmed rule %s=%d", rule, r.Code)
		}
	}
}

func TestAllowedHostCollectionPrivacyAPIAndIsolation(t *testing.T) {
	a, admin, ordinary := networkTestAPI(t)
	a.allowedHosts = NewAllowedHostLog(2)
	a.activityLog = NewActivityLog(1)
	a.activityLog.Add(ActivityEntry{Type: ActivityBlocked, Host: "keep.example"})
	a.activityLog.Add(ActivityEntry{Type: ActivityAllowed, URL: "https://private.example/path?secret=token", IP: "192.0.2.1", User: "private-client"})
	for _, host := range []string{"first.example", "https://private.example/path?secret=token", "127.0.0.1", "second.example", "third.example"} {
		a.allowedHosts.Add(host)
	}
	entries := a.allowedHosts.Recent()
	if len(entries) != 2 || entries[0].Host != "third.example" {
		t.Fatalf("bounded hosts=%+v", entries)
	}
	for _, token := range []string{"", ordinary} {
		r := doRequest(t, a, "GET", "/api/activity/allowed-hosts", nil, token)
		if r.Code != 401 && r.Code != 403 {
			t.Fatal("allowed host list exposed")
		}
	}
	r := doRequest(t, a, "GET", "/api/activity/allowed-hosts", nil, admin)
	var payload []map[string]any
	decodeJSON(t, r, &payload)
	for _, entry := range payload {
		if len(entry) != 3 || entry["host"] == nil || entry["id"] == nil || entry["timestamp"] == nil {
			t.Fatalf("extra collection fields=%v", entry)
		}
	}
	if len(a.activityLog.Recent(10)) != 1 || a.activityLog.Stats()[ActivityBlocked] != 1 {
		t.Fatal("host list changed activity retention or stats")
	}
	r = doRequest(t, a, "POST", "/api/network/draft", map[string]any{"feed": "allowed-hosts", "entryId": entries[0].ID, "scope": "network", "action": "block"}, admin)
	var draft activityDraft
	decodeJSON(t, r, &draft)
	if draft.Rule != "||third.example^" || !strings.Contains(draft.Effect, "Host-wide") || !strings.Contains(draft.Effect, "subdomains") {
		t.Fatalf("not explicit host-wide review: %+v", draft)
	}
}

func TestNetworkSafeOperatorDiagnostics(t *testing.T) {
	a, _, _ := networkTestAPI(t)
	p := newTestProxyHandler()
	p.store = a.store
	var output bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	defer slog.SetDefault(prior)
	state, _ := a.store.NetworkState()
	state.Subscriptions = []store.NetworkSubscription{{ID: "failure", URL: "https://user:credential@lists.example/path?token=secret", Enabled: true}}
	if err := a.store.SaveNetworkState("administrator", state.Revision, state, "subscription.create"); err != nil {
		t.Fatal(err)
	}
	p.blocklistSources = []string{"tmp/private-source-missing"}
	p.reloadBaseline()
	previous := p.getBaselineRules()
	if err := a.store.Close(); err != nil {
		t.Fatal(err)
	}
	p.reloadBaseline()
	for _, text := range []string{"network source failed", "baseline loaded", "network snapshot retained"} {
		if !strings.Contains(output.String(), text) {
			t.Fatalf("diagnostic missing %s: %s", text, output.String())
		}
	}
	for _, secret := range []string{"credential", "token=secret", "private-source-missing", "/path?"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("secret leaked: %s", output.String())
		}
	}
	if p.getBaselineRules() != previous {
		t.Fatal("DB error replaced last-good snapshot")
	}
}

func TestNetworkMultiSiteWildcardNeedsConfirmation(t *testing.T) {
	a, admin, _ := networkTestAPI(t)
	r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "*$domain=example.com|example.org"}, admin)
	if r.Code != 422 {
		t.Fatalf("two-site creation=%d", r.Code)
	}
	r = doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "*$domain=example.com"}, admin)
	if r.Code != 201 {
		t.Fatal(r.Body.String())
	}
	var state store.NetworkState
	decodeJSON(t, r, &state)
	r = doRequest(t, a, "PATCH", "/api/network/rules/"+state.Rules[0].ID, map[string]any{"revision": 1, "rule": "*$domain=example.com|example.org"}, admin)
	if r.Code != 422 {
		t.Fatalf("two-site widening=%d", r.Code)
	}
	after, _ := a.store.NetworkState()
	history, _ := a.store.NetworkHistory(0, 100)
	if after.Revision != 1 || after.Rules[0].Rule != "*$domain=example.com" || len(history) != 1 {
		t.Fatal("rejected widening changed settings/history")
	}
}

// NET-10: both rule polarities use the same matcher-based broad confirmation
// on creation, widening and enabling; rejection cannot alter state or history.
func TestNetworkProtocolWideRuleConfirmation(t *testing.T) {
	for _, pattern := range []string{`/https?/`, `/^https?:\/\//`, `/.{0,}/`, `/(.*)/`, `/.?/`, ":", "*/*", "|h", ".", "*.*", "*.", ".*"} {
		for _, prefix := range []string{"", "@@"} {
			t.Run(prefix+pattern, func(t *testing.T) {
				a, admin, _ := networkTestAPI(t)
				line := prefix + pattern
				checkUnchanged := func(revision int64, rule string, domain string) {
					t.Helper()
					state, _ := a.store.NetworkState()
					history, _ := a.store.NetworkHistory(0, 100)
					if state.Revision != revision || len(history) != int(revision) {
						t.Fatalf("rejected change altered revision/history: %+v history=%d", state, len(history))
					}
					if revision == 0 && len(state.Rules) != 0 {
						t.Fatal("rejected creation left a rule")
					}
					if revision > 0 && (state.Rules[0].Rule != rule || state.Rules[0].Domain != domain || state.Rules[0].Enabled != (revision == 1)) {
						t.Fatalf("rejected edit altered saved rule: %+v", state.Rules)
					}
				}
				r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": line}, admin)
				if r.Code != 422 || !strings.Contains(r.Body.String(), "requiresBroadConfirmation") {
					t.Fatalf("unconfirmed creation=%d %s", r.Code, r.Body.String())
				}
				if !strings.Contains(r.Body.String(), "May match every request") {
					t.Fatalf("warning implies a proven universal match: %s", r.Body.String())
				}
				checkUnchanged(0, "", "")
				scoped := line + "$domain=example.com"
				r = doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": scoped}, admin)
				if r.Code != 201 {
					t.Fatalf("single-site creation=%d %s", r.Code, r.Body.String())
				}
				var state store.NetworkState
				decodeJSON(t, r, &state)
				path := "/api/network/rules/" + state.Rules[0].ID
				r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 1, "rule": line}, admin)
				if r.Code != 422 {
					t.Fatalf("unconfirmed widening=%d", r.Code)
				}
				checkUnchanged(1, scoped, "")
				r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 1, "rule": line, "enabled": false}, admin)
				if r.Code != 200 {
					t.Fatalf("paused edit=%d %s", r.Code, r.Body.String())
				}
				r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 2, "enabled": true}, admin)
				if r.Code != 422 {
					t.Fatalf("unconfirmed enabling=%d", r.Code)
				}
				checkUnchanged(2, line, "")
				r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 2, "enabled": true, "confirmBroad": true}, admin)
				if r.Code != 200 {
					t.Fatalf("confirmed enabling=%d %s", r.Code, r.Body.String())
				}
				r = doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 3, "rule": line, "confirmBroad": true}, admin)
				if r.Code != 201 {
					t.Fatalf("confirmed creation=%d %s", r.Code, r.Body.String())
				}
			})
		}
	}
}

// NET-10: cosmetic warnings describe page visibility, not request blocking or
// TLS passthrough. Every refused mutation leaves both settings and audit intact.
func TestNetworkWholePageHidingConfirmation(t *testing.T) {
	for _, line := range []string{"##body", "##html", "##*", "##:root", "##html,body", "##body *", "##body > *", "##html *", "##html>*", "##:root *", "##:root > *", "##* *", "##*>*", "##html > * > *", "##.ad, :root >*", "##.ad, body"} {
		t.Run(line, func(t *testing.T) {
			a, admin, _ := networkTestAPI(t)
			reject := func(method, path string, body map[string]any) {
				t.Helper()
				before, _ := a.store.NetworkState()
				history, _ := a.store.NetworkHistory(0, 100)
				r := doRequest(t, a, method, path, body, admin)
				if r.Code != 422 || !strings.Contains(r.Body.String(), "requiresBroadConfirmation") || !strings.Contains(r.Body.String(), "hide entire pages") || strings.Contains(r.Body.String(), "HTTPS inspection") {
					t.Fatalf("cosmetic refusal=%d %s", r.Code, r.Body.String())
				}
				after, _ := a.store.NetworkState()
				afterHistory, _ := a.store.NetworkHistory(0, 100)
				oldJSON, _ := json.Marshal([]any{before, history})
				newJSON, _ := json.Marshal([]any{after, afterHistory})
				if !bytes.Equal(oldJSON, newJSON) {
					t.Fatal("refused cosmetic mutation changed settings or history")
				}
			}
			reject("POST", "/api/network/rules", map[string]any{"revision": 0, "rule": line})
			r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "##.ad"}, admin)
			if r.Code != 201 {
				t.Fatal(r.Body.String())
			}
			var state store.NetworkState
			decodeJSON(t, r, &state)
			path := "/api/network/rules/" + state.Rules[0].ID
			reject("PATCH", path, map[string]any{"revision": 1, "rule": line})
			r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 1, "rule": line, "domain": "example.com"}, admin)
			if r.Code != 200 {
				t.Fatalf("single-site hiding=%d %s", r.Code, r.Body.String())
			}
			reject("PATCH", path, map[string]any{"revision": 2, "domain": ""})
			r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 2, "domain": "", "enabled": false}, admin)
			if r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			reject("PATCH", path, map[string]any{"revision": 3, "enabled": true})
			r = doRequest(t, a, "PATCH", path, map[string]any{"revision": 3, "enabled": true, "confirmBroad": true}, admin)
			if r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			r = doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 4, "rule": line, "confirmBroad": true}, admin)
			if r.Code != 201 {
				t.Fatal(r.Body.String())
			}
		})
	}
}

func TestNetworkOrdinaryDotAndCosmeticRulesNeedNoConfirmation(t *testing.T) {
	for _, line := range []string{".com", ".js", "@@.com", "@@.js", "##div", "##*:not(.x)", "##body > .ad", "##:is(html,body)", "##body :is(*)", "##html:not(.x) > *", "##body > *:not(.x)", "##* > .ad", "##.ad", "##body .ad", "##body.ad", "##[data-label=',body,']"} {
		t.Run(line, func(t *testing.T) {
			a, admin, _ := networkTestAPI(t)
			r := doRequest(t, a, "POST", "/api/network/rules", map[string]any{"revision": 0, "rule": line}, admin)
			if r.Code != 201 {
				t.Fatal(r.Body.String())
			}
			var state store.NetworkState
			decodeJSON(t, r, &state)
			path := "/api/network/rules/" + state.Rules[0].ID
			for i, enabled := range []bool{false, true} {
				r = doRequest(t, a, "PATCH", path, map[string]any{"revision": i + 1, "enabled": enabled, "rule": line}, admin)
				if r.Code != 200 {
					t.Fatal(r.Body.String())
				}
			}
		})
	}
}

// NET-09: recency is per distinct hostname, not per request. A retained entry's
// ID must keep targeting that hostname, and an evicted ID can never retarget.
func TestAllowedHostsDistinctRecencyAndDraftTargets(t *testing.T) {
	a, admin, ordinary := networkTestAPI(t)
	a.allowedHosts = NewAllowedHostLog(200)
	a.activityLog = NewActivityLog(1)
	a.activityLog.Add(ActivityEntry{Type: ActivityBlocked, Host: "keep.example"})
	for i := 0; i < 200; i++ {
		a.allowedHosts.Add(fmt.Sprintf("host%d.example", i))
	}
	oldest := a.allowedHosts.Recent()[199]
	for i := 0; i < 500; i++ {
		a.allowedHosts.Add("HOST0.EXAMPLE.")
	}
	hosts := a.allowedHosts.Recent()
	if len(hosts) != 200 || hosts[0].Host != "host0.example" || hosts[0].ID != oldest.ID || hosts[0].Timestamp.Before(oldest.Timestamp) {
		t.Fatalf("repeat displaced distinct hosts or changed target: %+v", hosts)
	}
	seen := map[string]bool{}
	for _, host := range hosts {
		if seen[host.Host] {
			t.Fatalf("duplicate %s", host.Host)
		}
		seen[host.Host] = true
	}
	r := doRequest(t, a, "POST", "/api/network/draft", map[string]any{"feed": "allowed-hosts", "entryId": oldest.ID, "scope": "network", "action": "block"}, admin)
	var draft activityDraft
	decodeJSON(t, r, &draft)
	if r.Code != 200 || draft.Rule != "||host0.example^" {
		t.Fatalf("repeat retargeted draft: %d %+v", r.Code, draft)
	}
	evicted := hosts[199]
	a.allowedHosts.Add("new.example")
	if _, ok := a.allowedHosts.Entry(evicted.ID); ok {
		t.Fatal("oldest distinct host was not evicted")
	}
	r = doRequest(t, a, "POST", "/api/network/draft", map[string]any{"feed": "allowed-hosts", "entryId": evicted.ID, "scope": "network", "action": "block"}, admin)
	if r.Code != 409 {
		t.Fatalf("evicted draft=%d", r.Code)
	}
	a.allowedHosts.Add(evicted.Host)
	if a.allowedHosts.Recent()[0].ID == evicted.ID {
		t.Fatal("evicted target ID was reused")
	}
	r = doRequest(t, a, "GET", "/api/activity/allowed-hosts", nil, ordinary)
	if r.Code != 403 {
		t.Fatal("distinct hostname list exposed")
	}
	r = doRequest(t, a, "GET", "/api/activity/allowed-hosts", nil, admin)
	var payload []map[string]any
	decodeJSON(t, r, &payload)
	if len(payload) != 200 {
		t.Fatalf("capacity=%d", len(payload))
	}
	for _, host := range payload {
		if len(host) != 3 || host["host"] == nil || host["id"] == nil || host["timestamp"] == nil {
			t.Fatalf("extra identity fields: %v", host)
		}
	}
	if a.activityLog.Stats()[ActivityBlocked] != 1 || len(a.activityLog.Recent(10)) != 1 {
		t.Fatal("host recency displaced Activity")
	}
}

func TestAllowedHostsAcrossTransparentHTTPAndDNS(t *testing.T) {
	env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }), nil)
	target, _ := url.Parse(env.httpURL)
	env.handler.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target.Host)
	}
	env.handler.activityLog = NewActivityLog(1)
	env.handler.activityLog.Add(ActivityEntry{Type: ActivityBlocked, Host: "keep.example"})
	request := httptest.NewRequest("GET", "/private?token=secret", nil)
	request.Host = "allowed.example"
	request.RemoteAddr = "192.0.2.45:1234"
	(&transparentHTTPHandler{proxy: env.handler}).forwardHTTP(httptest.NewRecorder(), request, "allowed.example")
	if hosts := env.handler.allowedHosts.Recent(); len(hosts) != 1 || hosts[0].Host != "allowed.example" {
		t.Fatalf("transparent hostname collection=%+v", hosts)
	}
	upstream, shutdown := startMockUpstream(t, "203.0.113.1")
	defer shutdown()
	server := &dnsServer{proxy: env.handler, upstream: upstream, activity: env.handler.activityLog}
	query := new(dns.Msg)
	query.SetQuestion("dns-allowed.example.", dns.TypeA)
	server.ServeDNS(&decisionDNSWriter{}, query)
	hosts := env.handler.allowedHosts.Recent()
	if len(hosts) != 2 || hosts[0].Host != "dns-allowed.example" {
		t.Fatalf("DNS hosts=%+v", hosts)
	}
	if events := env.handler.activityLog.Recent(10); len(events) != 1 || events[0].Host != "keep.example" {
		t.Fatal("allowed capture affected detailed activity")
	}
}
