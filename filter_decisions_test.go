package main

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"ublproxy/internal/blocklist"
)

func decisionRules(lines ...string) *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	for _, line := range lines {
		rs.AddLine(line)
	}
	return rs
}

// RULE-04, RULE-01: personal exceptions override the baseline only for their owner.
func TestPersonalHeaderExceptionIsolation(t *testing.T) {
	p := newTestProxyHandler()
	p.baselineRules.Store(decisionRules("*$script,header=x-ad"))
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	p.userRules.Store("owner", decisionRules("@@||example.com^$script,header"))
	headers := http.Header{"X-Ad": {"yes"}}
	for _, tc := range []struct {
		ip, url string
		blocked bool
	}{
		{"owner", "https://example.com/ad.js", false},
		{"guest", "https://example.com/ad.js", true},
		{"owner", "https://other.com/ad.js", true},
	} {
		if got := p.shouldBlockByHeader(tc.ip, tc.url, blocklist.MatchContext{ResourceType: blocklist.ResourceScript}, headers); got != tc.blocked {
			t.Errorf("%s %s blocked=%v want %v", tc.ip, tc.url, got, tc.blocked)
		}
	}
}

// RULE-04, RULE-01, FLT-03: suppress only the owner's matching baseline scriptlet.
func TestPersonalScriptletExceptionIsolation(t *testing.T) {
	p := newTestProxyHandler()
	p.baselineRules.Store(decisionRules("example.com##+js(nowebrtc)"))
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	p.userRules.Store("owner", decisionRules("example.com#@#+js(nowebrtc)"))
	for _, tc := range []struct {
		ip       string
		injected bool
	}{{"owner", false}, {"guest", true}} {
		resp := &http.Response{Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader("<html><head></head><body></body></html>"))}
		body, _ := p.applyElementHiding(resp, "example.com", tc.ip)
		if got := strings.Contains(string(body), "RTCPeerConnection"); got != tc.injected {
			t.Errorf("%s scriptlet injected=%v want %v", tc.ip, got, tc.injected)
		}
	}
}

// ADM-05: response-header and parent-domain CONNECT blocks report the actual filter.
func TestBlockDecisionReporting(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	t.Run("header", func(t *testing.T) {
		env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Ad", "yes"); w.Write([]byte("ad")) }), decisionRules("*$header=x-ad"))
		env.handler.activityLog = NewActivityLog(10)
		client := env.httpClient(t)
		resp, err := client.Get(env.httpURL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		entries := env.handler.activityLog.Recent(1)
		if len(entries) != 1 || entries[0].Rule != "*$header=x-ad" {
			t.Fatalf("activity=%+v", entries)
		}
	})
	t.Run("connect", func(t *testing.T) {
		p := newTestProxyHandler()
		p.baselineRules.Store(decisionRules("||example.com^"))
		p.activityLog = NewActivityLog(10)
		req := httptest.NewRequest(http.MethodConnect, "http://sub.example.com:443", nil)
		req.Host = "sub.example.com:443"
		p.handleConnect(httptest.NewRecorder(), req)
		entries := p.activityLog.Recent(1)
		if len(entries) != 1 || entries[0].Rule != "||example.com^" {
			t.Fatalf("activity=%+v", entries)
		}
	})
	if !strings.Contains(logs.String(), "*$header=x-ad") || !strings.Contains(logs.String(), "||example.com^") {
		t.Errorf("missing actual rule in logs: %s", logs.String())
	}
}

// ADM-05: DNS shares host matching and reports the parent entry in Activity and logs.
func TestDNSDecisionReporting(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	p := newTestProxyHandler()
	p.baselineRules.Store(decisionRules("||example.com^"))
	activity := NewActivityLog(10)
	ds := &dnsServer{proxy: p, activity: activity}
	msg := new(dns.Msg)
	msg.SetQuestion("sub.example.com.", dns.TypeA)
	writer := &decisionDNSWriter{}
	ds.ServeDNS(writer, msg)
	if writer.reply == nil || len(writer.reply.Answer) != 1 {
		t.Fatalf("missing blocked answer: %+v", writer.reply)
	}
	entries := activity.Recent(1)
	if len(entries) != 1 || entries[0].Rule != "||example.com^" {
		t.Errorf("activity=%+v", entries)
	}
	if !strings.Contains(logs.String(), "||example.com^") {
		t.Errorf("missing actual rule: %s", logs.String())
	}
}

// A synchronous writer makes assertions after both response and logging finish.
type decisionDNSWriter struct{ reply *dns.Msg }

func (w *decisionDNSWriter) LocalAddr() net.Addr { return &net.UDPAddr{Port: 53} }
func (w *decisionDNSWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345}
}
func (w *decisionDNSWriter) WriteMsg(msg *dns.Msg) error { w.reply = msg; return nil }
func (w *decisionDNSWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *decisionDNSWriter) Close() error                { return nil }
func (w *decisionDNSWriter) TsigStatus() error           { return nil }
func (w *decisionDNSWriter) TsigTimersOnly(bool)         {}
func (w *decisionDNSWriter) Hijack()                     {}

// RULE-04: baseline exceptions do not suppress a user's independent blocks.
func TestPersonalBlocksSurviveBaselineExceptions(t *testing.T) {
	p := newTestProxyHandler()
	p.baselineRules.Store(decisionRules("@@*$header", "example.com#@#+js(nowebrtc)"))
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	p.userRules.Store("owner", decisionRules("*$header=x-ad", "example.com##+js(nowebrtc)"))
	if !p.shouldBlockByHeader("owner", "https://example.com/", blocklist.MatchContext{}, http.Header{"X-Ad": {"yes"}}) {
		t.Error("baseline exception suppressed personal header block")
	}
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader("<html><head></head><body></body></html>"))}
	body, _ := p.applyElementHiding(resp, "example.com", "owner")
	if !strings.Contains(string(body), "RTCPeerConnection") {
		t.Error("baseline exception suppressed personal scriptlet")
	}
}

// RULE-01, RULE-04, ADM-05: named exceptions cancel only their target filter,
// and matching continues to the actual winning block in either rule layer.
func TestNamedHeaderExceptionScope(t *testing.T) {
	for _, layer := range []string{"baseline", "personal", "cross"} {
		t.Run(layer, func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				blocks    []string
				exception string
				want      string
			}{
				{"unrelated name", []string{"*$header=x-ad"}, "@@||example.com^$header=x-other", "*$header=x-ad"},
				{"matching name", []string{"*$header=x-ad"}, "@@||example.com^$header=x-ad", ""},
				{"blanket", []string{"*$header=x-ad", "*$header=x-other"}, "@@||example.com^$header", ""},
				{"wrong domain", []string{"*$header=x-ad"}, "@@||other.com^$header=x-ad", "*$header=x-ad"},
				{"wrong type", []string{"*$header=x-ad"}, "@@||example.com^$image,header=x-ad", "*$header=x-ad"},
				{"matching type", []string{"*$header=x-ad"}, "@@||example.com^$script,header=x-ad", ""},
				{"wrong page domain", []string{"*$header=x-ad"}, "@@*$domain=other.com,header=x-ad", "*$header=x-ad"},
				{"matching page domain", []string{"*$header=x-ad"}, "@@*$domain=page.com,header=x-ad", ""},
				{"different value", []string{"*$header=x-ad:yes"}, "@@||example.com^$header=x-ad:no", "*$header=x-ad:yes"},
				{"matching value", []string{"*$header=x-ad:yes"}, "@@||example.com^$header=X-Ad:yes", ""},
				{"different predicate", []string{"*$header=x-ad:yes"}, "@@||example.com^$header=x-ad:/yes/", "*$header=x-ad:yes"},
				{"matching regex", []string{"*$header=x-ad:/yes/"}, "@@||example.com^$header=x-ad:/yes/", ""},
				{"different negation", []string{"*$header=x-ad:~no"}, "@@||example.com^$header=x-ad:no", "*$header=x-ad:~no"},
				{"matching negation", []string{"*$header=x-ad:~no"}, "@@||example.com^$header=x-ad:~no", ""},
				{"next header", []string{"*$header=x-ad", "||example.com^$header=x-other"}, "@@||example.com^$header=x-ad", "||example.com^$header=x-other"},
				{"next predicate", []string{"*$header=x-ad:yes", "*$header=x-ad:other"}, "@@||example.com^$header=x-ad:yes", "*$header=x-ad:other"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					p := newTestProxyHandler()
					p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
					if layer == "baseline" {
						p.baselineRules.Store(decisionRules(append(append([]string{}, tc.blocks...), tc.exception)...))
					}
					if layer == "personal" {
						p.userRules.Store("owner", decisionRules(append(append([]string{}, tc.blocks...), tc.exception)...))
					}
					if layer == "cross" {
						p.baselineRules.Store(decisionRules(tc.blocks...))
						p.userRules.Store("owner", decisionRules(tc.exception))
					}
					headers := http.Header{"X-Ad": {"yes other"}, "X-Other": {"yes"}}
					ctx := blocklist.MatchContext{ResourceType: blocklist.ResourceScript, PageDomain: "page.com"}
					rule, blocked := p.headerBlockingRule("owner", "https://example.com/a", ctx, headers)
					if rule != tc.want || blocked != (tc.want != "") {
						t.Errorf("rule=%q blocked=%v want %q", rule, blocked, tc.want)
					}
					if layer == "cross" {
						rule, blocked = p.headerBlockingRule("guest", "https://example.com/a", ctx, headers)
						if !blocked || rule != tc.blocks[0] {
							t.Errorf("guest rule=%q blocked=%v want %q", rule, blocked, tc.blocks[0])
						}
					}
				})
			}
		})
	}
}

// RULE-04, ADM-05: cancelling the first personal block must still check baseline
// blocks, and Activity/logs must identify that surviving rule.
func TestNamedHeaderExceptionWinningRuleReporting(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Ad", "yes")
		w.Header().Set("X-Other", "yes")
		w.Write([]byte("body"))
	}), decisionRules("*$header=x-other"))
	env.handler.sessions = newSessionMap()
	env.handler.sessions.Set("127.0.0.1", sessionEntry{CredentialID: "owner"})
	env.handler.userRules.Store("owner", decisionRules("*$header=x-ad", "@@*$header=x-ad"))
	env.handler.activityLog = NewActivityLog(10)
	resp, err := env.httpClient(t).Get(env.httpURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status=%d want 204", resp.StatusCode)
	}
	entries := env.handler.activityLog.Recent(1)
	if len(entries) != 1 || entries[0].Rule != "*$header=x-other" {
		t.Errorf("activity=%+v", entries)
	}
	if !strings.Contains(logs.String(), "*$header=x-other") {
		t.Errorf("winning rule absent from logs: %s", logs.String())
	}
}

// A query exception must leave HTTPS interception and request blocking intact.
func TestRemoveParamInterceptedRequest(t *testing.T) {
	rules := decisionRules("$doc,removeparam=ref", "$removeparam=utm_source", "@@||shop.test^$removeparam=ref", "||shop.test/blocked", "$removeparam=smid,domain=~shop.test", "$removeparam=snr,domain=shop.test")
	env := startInterceptedEnv(t, "connect", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Target", r.RequestURI)
	}), rules)
	// Fail before a regression could dial the fixture host outside loopback.
	if env.proxy.isHostExcepted("127.0.0.1", "shop.test") {
		t.Fatal("parameter exception enabled HTTPS passthrough")
	}
	for _, tc := range []struct {
		path, target string
		status       int
	}{
		{"/?ref=mail&utm_source=ad&item=a%2Bb&item=c", "/?ref=mail&item=a%2Bb&item=c", 200},
		{"/blocked?ref=mail&utm_source=ad", "", 204},
		{"/?smid=keep&snr=remove", "/?smid=keep", 200},
		{"/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=x&utm_source=y", "/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=x&utm_source=y", 200},
		{"/blocked?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=x&utm_source=y", "", 204},
	} {
		conn := dialProxyHost(t, env, "shop.test", true)
		got := roundTrip(t, conn, browserRequest(t, "shop.test", tc.path))
		if got.err != nil {
			t.Fatal(got.err)
		}
		if got.resp.StatusCode != tc.status || got.resp.Header.Get("X-Target") != tc.target {
			t.Errorf("%s: status=%d target=%q, want %d %q", tc.path, got.resp.StatusCode, got.resp.Header.Get("X-Target"), tc.status, tc.target)
		}
	}
}

// RULE-01, RULE-04: only the owner's exceptions override network removals.
func TestPersonalRemoveParamExceptions(t *testing.T) {
	p := newTestProxyHandler()
	p.baselineRules.Store(decisionRules("$removeparam=ref", "$removeparam=id,important", "$removeparam=x", "@@||shop.test^$removeparam=local", "||shop.test/blocked"))
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	p.sessions.Set("other", sessionEntry{CredentialID: "other"})
	p.userRules.Store("owner", decisionRules("@@||shop.test^$doc,removeparam=ref", "@@||shop.test^$removeparam=id", "@@||keep.test^$removeparam", "$removeparam=local"))
	p.userRules.Store("other", decisionRules("$removeparam=local"))
	for _, tc := range []struct {
		ip, host string
		typ      blocklist.ResourceType
		want     string
	}{
		{"owner", "shop.test", blocklist.ResourceDocument, "ref=1&id=2&v=5"},
		{"owner", "shop.test", blocklist.ResourceScript, "id=2&v=5"},
		{"owner", "else.test", blocklist.ResourceDocument, "v=5"},
		{"owner", "keep.test", blocklist.ResourceDocument, "ref=1&id=2&x=3&local=4&v=5"},
		{"guest", "shop.test", blocklist.ResourceDocument, "local=4&v=5"},
		{"other", "shop.test", blocklist.ResourceDocument, "v=5"},
	} {
		ctx := blocklist.MatchContext{ResourceType: tc.typ}
		base := "https://" + tc.host + "/?"
		got := p.applyRemoveParams(tc.ip, base+"ref=1&id=2&x=3&local=4&v=5", ctx)
		if got != base+tc.want {
			t.Errorf("%s %s type %v: got %q want %q", tc.ip, tc.host, tc.typ, got, base+tc.want)
		}
	}
	if p.isHostExcepted("owner", "shop.test") || !p.shouldBlock("owner", "https://shop.test/blocked", blocklist.MatchContext{ResourceType: blocklist.ResourceDocument}) {
		t.Error("personal parameter exception bypassed filtering")
	}
}

func TestRemoveParamLayersUseOriginalURL(t *testing.T) {
	p := newTestProxyHandler()
	p.baselineRules.Store(decisionRules("$removeparam=tracking"))
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	p.userRules.Store("owner", decisionRules("$removeparam=ref", "@@tracking=1$removeparam=ref"))
	got := p.applyRemoveParams("owner", "https://shop.test/?tracking=1&ref=keep", blocklist.MatchContext{})
	if got != "https://shop.test/?ref=keep" {
		t.Fatalf("personal exception lost its trigger: %s", got)
	}
}

func TestRemoveParamCrossSiteScope(t *testing.T) {
	rules := decisionRules("$third-party,removeparam=ref", "$removeparam=campaign,domain=shop.test", "$removeparam=source,domain=news.test", "||shop.test/blocked$domain=news.test")
	env := startInterceptedEnv(t, "connect", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Target", r.RequestURI) }), rules)
	for _, tc := range []struct {
		dest, path, want string
		status           int
	}{
		{"document", "/callback?code=a%2Bb&ref=z&campaign=x&state=a+z&source=y", "/callback?code=a%2Bb&state=a+z&source=y", 200},
		{"script", "/file.js?campaign=x&source=y", "/file.js?campaign=x", 200},
		{"document", "/blocked?campaign=x", "", 204},
	} {
		req := browserRequest(t, "shop.test", tc.path)
		req.Header.Set("Referer", "https://news.test/")
		req.Header.Del("Sec-Fetch-Site")
		req.Header.Set("Sec-Fetch-Dest", tc.dest)
		if tc.dest == "script" {
			req.Header.Set("Sec-Fetch-Mode", "no-cors")
		}
		got := roundTrip(t, dialProxyHost(t, env, "shop.test", true), req)
		if got.err != nil {
			t.Fatal(got.err)
		}
		if got.resp.StatusCode != tc.status || got.resp.Header.Get("X-Target") != tc.want {
			t.Errorf("%s: got status %d, target %q, want %d %q", tc.path, got.resp.StatusCode, got.resp.Header.Get("X-Target"), tc.status, tc.want)
		}
	}
}
