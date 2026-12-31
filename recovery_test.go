package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRecoveryBoundary(t *testing.T) {
	a := testAPI(t)
	token := registerAndGetToken(t, a)
	other := registerWithCredIDAndGetToken(t, a, []byte("second"))
	s, err := a.store.ValidateSession(token)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := a.store.ValidateSession(other)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.recovery.now = func() time.Time { return now }
	call := func(method, tok, host, id string, want int) recoveryState {
		t.Helper()
		w := doRequest(t, a, method, "/api/rules/recovery", map[string]string{"host": host, "id": id}, tok)
		if w.Code != want {
			t.Fatalf("%s %q got %d want %d", method, host, w.Code, want)
		}
		var st recoveryState
		if want == 200 {
			decodeJSON(t, w, &st)
		}
		return st
	}
	const start = "READ.test."
	call("POST", "", start, "", 401)
	call("GET", "bad", "", "", 401)
	for _, host := range []string{"", "*.test", "https://read.test/article?q=x", "read.test:443", "read.test/", "user@read.test", "read..test", "read.test#x", "read.test?count=1", "-a.test", "test", "127.0.0.1"} {
		call("POST", token, host, "", 400)
	}
	first := call("POST", token, start, "", 200)
	if st := first; st.ID == "" || st.Host != "read.test" || st.Seconds != 600 {
		t.Fatal(st)
	}
	if st := call("GET", other, "", "", 200); st.Host != "" {
		t.Fatal(st)
	}
	call("POST", token, "else.test", first.ID, 409)
	call("DELETE", token, "else.test", first.ID, 409)
	call("DELETE", other, "read.test", first.ID, 409)
	p := selectorProxy(decisionRules("read.test##.notice", "##.ad", "read.test##+js(set, adsLoaded, true)", "||tracker.test^"), nil)
	p.api = a
	p.sessions.Set("owner", sessionEntry{CredentialID: s.CredentialID})
	p.sessions.Set("other", sessionEntry{CredentialID: s2.CredentialID})
	p.userRules.Store(s.CredentialID, decisionRules("read.test###wall", "##.personal"))
	check := func(ip, host string, pause bool) {
		t.Helper()
		const page = `<html><head></head><body><aside class="notice" id="wall">test</aside><div class="ad personal"></div><script src="https://tracker.test/a"></script></body></html>`
		resp := cspPage(http.Header{"Content-Security-Policy": {"default-src 'self'"}}, page)
		out, stats := p.applyElementHiding(resp, host, ip)
		html := string(out)
		if stats.Stripped != 1 || strings.Contains(html, "tracker.test") || !strings.Contains(html, "adsLoaded") || !strings.Contains(html, "<script nonce=") {
			t.Fatal(ip, host, "lost blocking or scriptlet")
		}
		if hidesSelector(html, ".notice") == pause || hidesSelector(html, ".ad") == pause || (ip == "owner" && (hidesSelector(html, "#wall") == pause || hidesSelector(html, ".personal") == pause)) {
			t.Fatalf("%s %s pause=%v hidden=%d", ip, host, pause, stats.Hidden)
		}
		if pause && (stats.Hidden != 0 || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store")) {
			t.Fatal("cache or hiding")
		}
	}
	check("owner", "read.test", true)
	check("owner", "sub.read.test", false)
	p.sessions.Set("second-device", sessionEntry{CredentialID: s.CredentialID})
	check("second-device", "read.test", true)
	check("other", "read.test", false)
	check("guest", "read.test", false)
	now = now.Add(599 * time.Second)
	if st := call("GET", token, "", "", 200); st.Seconds != 1 {
		t.Fatal(st)
	}
	check("owner", "read.test", true)
	now = now.Add(time.Second)
	check("owner", "read.test", false)
	if st := call("GET", token, "", "", 200); st.Host != "" {
		t.Fatal(st)
	}
	second := call("POST", token, start, "", 200)
	call("DELETE", token, start, first.ID, 409)
	check("owner", "read.test", true)
	call("DELETE", token, start, second.ID, 200)
	check("owner", "read.test", false)
}

func TestRecoveryThroughProxy(t *testing.T) {
	a := testAPI(t)
	tok := registerAndGetToken(t, a)
	s, err := a.store.ValidateSession(tok)
	if err != nil {
		t.Fatal(err)
	}
	const article = `<html><head></head><body><aside class="notice" id="wall"></aside><div class="ad-slot personal"></div><script src="https://tracker.test/pixel.js"></script></body></html>`
	env := startInterceptedEnv(t, "connect", true, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("X-Target", q.RequestURI)
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(article))
	}), decisionRules("read.test##.notice", "##.ad-slot", "read.test##+js(set, adsLoaded, true)", "||tracker.test/pixel.js", "$removeparam=utm_source"))
	p := env.proxy
	p.sessions = newSessionMap()
	p.sessions.Set("127.0.0.1", sessionEntry{CredentialID: s.CredentialID})
	p.userRules.Store(s.CredentialID, decisionRules("read.test###wall", "##.personal"))
	p.api = a
	load := func(active bool) {
		req := browserRequest(t, "read.test", "/?utm_source=abc&keep=x")
		req.Header.Set("Accept-Encoding", "identity")
		got := roundTrip(t, dialProxyHost(t, env, "read.test", true), req)
		if got.err != nil {
			t.Fatal(got.err)
		}
		html := string(got.body)
		if got.resp.StatusCode != 200 || got.resp.Header.Get("X-Target") != "/?keep=x" || strings.Contains(html, "tracker.test") || !strings.Contains(html, "adsLoaded") {
			t.Fatal("request filtering", got.resp.StatusCode, got.resp.Header.Get("X-Target"))
		}
		for _, sel := range []string{".notice", "#wall", ".ad-slot", ".personal"} {
			if hidesSelector(html, sel) == active {
				t.Fatalf("active=%v selector=%s", active, sel)
			}
		}
	}

	load(false)
	const path = "/api/rules/recovery"
	var state recoveryState
	decodeJSON(t, doRequest(t, a, "POST", path, map[string]string{"host": "read.test"}, tok), &state)
	load(true)
	req := browserRequest(t, "tracker.test", "/pixel.js")
	req.Header.Set("Sec-Fetch-Dest", "script")
	req.Header.Set("Sec-Fetch-Mode", "no-cors")
	got := roundTrip(t, dialProxyHost(t, env, "tracker.test", true), req)
	if got.err != nil || got.resp.StatusCode != 204 {
		t.Fatal("tracker escaped", got.err)
	}

	if w := doRequest(t, a, "DELETE", path, map[string]string{"id": state.ID, "host": state.Host}, tok); w.Code != 200 {
		t.Fatal(w.Code)
	}
	load(false)
}

// RULE-05: even when no other edits remain, a reload must get a fresh
// representation and the browser must not reuse it once the pause ends.
func TestRecoveryCSSOnly(t *testing.T) {
	a := testAPI(t)
	tok := registerAndGetToken(t, a)
	sess, err := a.store.ValidateSession(tok)
	if err != nil {
		t.Fatal(err)
	}
	p := selectorProxy(decisionRules("read.test##.notice"), nil)
	p.api = a
	p.sessions.Set("owner", sessionEntry{CredentialID: sess.CredentialID})
	if w := doRequest(t, a, "POST", "/api/rules/recovery", map[string]string{"host": "read.test"}, tok); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if !p.htmlFilteringMayApply("read.test", "owner") {
		t.Fatal("skipped revalidation refetch")
	}
	resp := cspPage(http.Header{"Cache-Control": {"public, max-age=3600"}}, "<html><body></body></html>")
	if p.planHTML(resp, "read.test", "owner") != nil || resp.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatal("unexpected recovery plan or cache policy")
	}
}
