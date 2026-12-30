package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
)

// RULE-13: the switch affects only this account's next GET navigation.
func TestTrackingCleanup(t *testing.T) {
	api := testAPI(t)
	const path = "/api/rules/tracking-cleanup"
	owner := registerAndGetToken(t, api)
	other := registerWithCredIDAndGetToken(t, api, []byte("other"))
	session, err := api.store.ValidateSession(owner)
	if err != nil {
		t.Fatal(err)
	}
	env := startInterceptedEnv(t, "connect", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Target", r.RequestURI) }), decisionRules("$removeparam=network"))
	p := env.proxy
	p.store = api.store
	p.sessions = newSessionMap()
	api.onRulesChanged = p.invalidateUserRules
	p.sessions.Set("127.0.0.1", sessionEntry{CredentialID: session.CredentialID})
	request := func(method, token string, body any, status int) bool {
		t.Helper()
		rec := doRequest(t, api, method, path, body, token)
		if rec.Code != status {
			t.Fatalf("%s: got %d %s, want %d", method, rec.Code, rec.Body.String(), status)
		}
		if status != 200 {
			return false
		}
		var result struct{ Enabled *bool }
		decodeJSON(t, rec, &result)
		if result.Enabled == nil {
			t.Fatal("missing enabled")
		}
		return *result.Enabled
	}
	check := func(method, dest, raw, want string) {
		t.Helper()
		req := browserRequest(t, "shop.test", raw)
		req.Method = method
		if dest == "" {
			req.Header.Del("Sec-Fetch-Dest")
		} else {
			req.Header.Set("Sec-Fetch-Dest", dest)
		}
		got := roundTrip(t, dialProxyHost(t, env, "shop.test", true), req)
		if got.err != nil {
			t.Fatal(got.err)
		}
		if target := got.resp.Header.Get("X-Target"); target != want {
			t.Errorf("%s %s got %q want %q", method, dest, target, want)
		}
	}
	on := map[string]bool{"enabled": true}
	request("GET", "", nil, 401)
	request("PATCH", "", on, 401)
	request("PATCH", owner, map[string]any{"enabled": nil}, 400)
	request("PATCH", owner, map[string]any{}, 400)
	if request("GET", owner, nil, 200) {
		t.Fatal("enabled by default")
	}
	const keep = "/?ref=a&code=a%2Bb&state=a+z&utm_id=1&UTM_SOURCE=2&flag&x=1&x=2"
	const raw = keep + "&gclid=1&fbclid=2&msclkid=3&utm_source=a&utm_medium=b&utm_campaign=c&utm_content=d&utm_term=e&gclid=4"
	check("GET", "document", raw, raw)
	if !request("PATCH", owner, on, 200) || !request("GET", owner, nil, 200) || request("GET", other, nil, 200) {
		t.Fatal("wrong account state")
	}
	check("GET", "document", raw, keep)
	check("POST", "document", raw, raw)
	check("CUSTOM", "document", raw, raw)
	for _, dest := range []string{"script", "iframe", "empty", ""} {
		check("GET", dest, raw, raw)
	}
	signed := raw + "&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=x"
	check("GET", "document", signed, signed)
	for _, rule := range []string{"@@||shop.test^$removeparam=gclid", "$removeparam=custom"} {
		if rec := doRequest(t, api, "POST", "/api/rules", map[string]string{"rule": rule}, owner); rec.Code != 201 {
			t.Fatal(rec.Body.String())
		}
	}
	const combined = "/?gclid=1&utm_source=x&custom=y&network=z"
	check("GET", "document", combined, "/?gclid=1")
	p.sessions.Delete("127.0.0.1")
	check("GET", "document", combined, "/?gclid=1&utm_source=x&custom=y")
	p.sessions.Set("127.0.0.1", sessionEntry{CredentialID: session.CredentialID})
	if request("PATCH", owner, map[string]bool{"enabled": false}, 200) {
		t.Fatal("still enabled")
	}
	check("GET", "document", combined, "/?gclid=1&utm_source=x")
}

// A missing subscription might contain a personal cleanup exception.
func TestTrackingCleanupRecovery(t *testing.T) {
	db := subscriptionTestStore(t)
	if err := db.SetTrackingCleanup("alice", true); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "list.txt")
	if _, err := db.CreateSubscription("alice", missing, "fixture"); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db}
	if p.getUserRules("alice").TrackingCleanup {
		t.Error("cleanup ran without exceptions")
	}
	if err := os.WriteFile(missing, []byte("@@||shop.test^$removeparam=gclid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if p.getUserRules("alice").TrackingCleanup {
		t.Error("retried immediately")
	}
	if _, ok := p.userRulesRetryAfter["alice"]; !ok {
		t.Fatal("missing retry")
	}
	p.userRulesRetryAfter["alice"] = time.Now().Add(-time.Second)
	if !p.getUserRules("alice").TrackingCleanup {
		t.Error("cleanup did not recover")
	}
	p.sessions = newSessionMap()
	p.sessions.Set("owner", sessionEntry{CredentialID: "alice"})
	ctx := blocklist.MatchContext{ResourceType: blocklist.ResourceDocument, DocumentNavigation: true, Method: "GET"}
	if got := p.applyRemoveParams("owner", "https://shop.test/?gclid=keep&utm_source=drop", ctx); got != "https://shop.test/?gclid=keep" {
		t.Errorf("recovered subscription exception: %s", got)
	}
	if _, ok := p.userRulesRetryAfter["alice"]; ok {
		t.Error("retry still pending")
	}
}

func TestTrackingCleanupReadError(t *testing.T) {
	db := subscriptionTestStore(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	p := &proxyHandler{store: db}
	if p.getUserRules("alice").TrackingCleanup {
		t.Error("cleanup ran without preference")
	}
	p.store = subscriptionTestStore(t)
	if err := p.store.SetTrackingCleanup("alice", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.userRulesRetryAfter["alice"]; !ok {
		t.Fatal("failed preference read cached indefinitely")
	}
	p.userRulesRetryAfter["alice"] = time.Now().Add(-time.Second)
	if !p.getUserRules("alice").TrackingCleanup {
		t.Error("preference did not recover")
	}
}
