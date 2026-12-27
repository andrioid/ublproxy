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
		body, _ := p.applyElementHiding(resp, "example.com", tc.ip, true)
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
	body, _ := p.applyElementHiding(resp, "example.com", "owner", true)
	if !strings.Contains(string(body), "RTCPeerConnection") {
		t.Error("baseline exception suppressed personal scriptlet")
	}
}
