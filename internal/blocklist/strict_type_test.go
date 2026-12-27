package blocklist_test

import (
	"net/http"
	"testing"

	"ublproxy/internal/blocklist"
)

// Issue #6: rules restricted to resource types must require positive
// evidence of that type. An unknown type (0) must not satisfy $ping etc.
func TestTypedRulesRequirePositiveEvidence(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		url     string
		resType blocklist.ResourceType
		want    bool
	}{
		{"ping rule ignores unknown type", "*$ping,third-party", "http://fedoraproject.org/static/hotspot.txt", 0, false},
		{"ping rule ignores xhr", "*$ping,third-party", "http://tracker.net/collect", blocklist.ResourceXMLHTTPRequest, false},
		{"ping rule matches ping", "*$ping,third-party", "http://tracker.net/collect", blocklist.ResourcePing, true},
		{"beacon alias matches ping", "||tracker.net^$beacon", "http://tracker.net/collect", blocklist.ResourcePing, true},
		{"ping is distinct from other", "||tracker.net^$other", "http://tracker.net/collect", blocklist.ResourcePing, false},
		{"other is distinct from ping", "||tracker.net^$ping", "http://tracker.net/collect", blocklist.ResourceOther, false},
		{"all includes ping", "||tracker.net^$all", "http://tracker.net/collect", blocklist.ResourcePing, true},
		{"script rule ignores unknown type", "/ads/*$script", "http://example.com/ads/tracker", 0, false},
		{"untyped rule still matches unknown type", "/ads/*", "http://example.com/ads/tracker", 0, true},
		{"exclude-only rule matches unknown type", "/ads/*$~script", "http://example.com/ads/tracker", 0, true},
		{"exclude-only rule skips excluded type", "/ads/*$~script", "http://example.com/ads/tracker", blocklist.ResourceScript, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, err := blocklist.Compile(tt.pattern)
			if err != nil {
				t.Fatalf("Compile(%q): %v", tt.pattern, err)
			}
			ctx := blocklist.MatchContext{PageDomain: "other.com", ResourceType: tt.resType}
			if got := rule.MatchWithContext(tt.url, ctx); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Issue #6 end-to-end at the RuleSet level: only *$ping,third-party loaded,
// requests from the reproduction must not be blocked.
func TestPingRuleDoesNotBlockOrdinaryRequests(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("*$ping,third-party")

	mk := func(method, url string, hdr map[string]string) *http.Request {
		req, _ := http.NewRequest(method, url, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		return req
	}
	cases := []struct {
		name string
		req  *http.Request
		want bool
	}{
		{"fedora GET accept */*", mk("GET", "http://fedoraproject.org/static/hotspot.txt", map[string]string{"Accept": "*/*"}), false},
		{"fedora GET accept text/html", mk("GET", "http://fedoraproject.org/static/hotspot.txt", map[string]string{"Accept": "text/html"}), false},
		{"empty API POST", mk("POST", "https://identity.bitwarden.com/connect/token", nil), false},
		{"hyperlink audit ping", mk("POST", "http://tracker.net/collect", map[string]string{"Ping-To": "http://dest.com/", "Content-Type": "text/ping"}), true},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			ctx := blocklist.MatchContext{ResourceType: blocklist.InferResourceType(tt.req), Method: tt.req.Method}
			if got := rs.ShouldBlockRequest(tt.req.URL.String(), ctx); got != tt.want {
				t.Errorf("ShouldBlockRequest = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestInferResourceTypePing(t *testing.T) {
	tests := []struct {
		name string
		hdr  map[string]string
	}{
		{"Ping-To header", map[string]string{"Ping-To": "http://dest.com/"}},
		{"Ping-From header", map[string]string{"Ping-From": "http://page.com/"}},
		{"text/ping content type", map[string]string{"Content-Type": "text/ping"}},
		{"ping beats Sec-Fetch-Dest empty", map[string]string{"Sec-Fetch-Dest": "empty", "Content-Type": "text/ping"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", "http://tracker.net/collect", nil)
			for k, v := range tt.hdr {
				req.Header.Set(k, v)
			}
			if got := blocklist.InferResourceType(req); got != blocklist.ResourcePing {
				t.Errorf("got %d, want ResourcePing (%d)", got, blocklist.ResourcePing)
			}
		})
	}
}

// Explicit party from Sec-Fetch-Site overrides the Referer-based heuristic.
func TestExplicitPartyContext(t *testing.T) {
	third, _ := blocklist.Compile("||cdn.example.com^$third-party")
	first, _ := blocklist.Compile("||cdn.example.com^$~third-party")
	url := "http://cdn.example.com/lib"

	sameSite := blocklist.MatchContext{PageDomain: "www.example.com", Party: blocklist.PartyFirst}
	if third.MatchWithContext(url, sameSite) {
		t.Error("$third-party should not match an explicitly first-party request")
	}
	if !first.MatchWithContext(url, sameSite) {
		t.Error("$~third-party should match an explicitly first-party request")
	}

	cross := blocklist.MatchContext{Party: blocklist.PartyThird}
	if !third.MatchWithContext(url, cross) {
		t.Error("$third-party should match an explicitly third-party request")
	}

	// No signal at all keeps the existing fallback: treated as third-party.
	if !third.MatchWithContext(url, blocklist.MatchContext{}) {
		t.Error("missing page context should still fall back to third-party")
	}
}

// Host-level checks (CONNECT/SNI) only know the hostname, not the request
// type. Typed host-wide exceptions must keep applying there, as before.
func TestMatchesExceptionHostKeepsTypedExceptions(t *testing.T) {
	for _, line := range []string{"@@||cdn.example^$script", "@@||cdn.example^$~script", "@@||cdn.example^"} {
		rs := blocklist.NewRuleSet()
		rs.AddLine(line)
		if !rs.MatchesExceptionHost("cdn.example") {
			t.Errorf("%s: MatchesExceptionHost = false, want true", line)
		}
	}
}

// MatchBlockingRule reports which filter caused a block, so logs and the
// Activity feed can name it (issue #6 follow-up).
func TestMatchBlockingRule(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("*$ping,third-party")
	rs.AddLine("||ads.example^")
	rs.AddLine("||track.example/pixel$image")
	rs.AddLine("/banner/*")
	rs.AddLine("@@/banner/ok")
	rs.AddLine("||evil.example^$important")
	rs.AddLine("@@||evil.example^")

	tests := []struct {
		name     string
		url      string
		resType  blocklist.ResourceType
		wantRule string
		wantOK   bool
	}{
		{"generic typed rule", "http://tracker.net/collect", blocklist.ResourcePing, "*$ping,third-party", true},
		{"hostname rule via parent domain", "http://cdn.ads.example/x.js", blocklist.ResourceScript, "||ads.example^", true},
		{"domain-indexed rule", "http://track.example/pixel", blocklist.ResourceImage, "||track.example/pixel$image", true},
		{"generic untyped rule", "http://site.com/banner/1", 0, "/banner/*", true},
		{"exception wins", "http://site.com/banner/ok", 0, "", false},
		{"important beats exception", "http://evil.example/", 0, "||evil.example^$important", true},
		{"no match", "http://site.com/page", 0, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := blocklist.MatchContext{ResourceType: tt.resType}
			rule, ok := rs.MatchBlockingRule(tt.url, ctx)
			if rule != tt.wantRule || ok != tt.wantOK {
				t.Errorf("MatchBlockingRule = (%q, %v), want (%q, %v)", rule, ok, tt.wantRule, tt.wantOK)
			}
			if got := rs.ShouldBlockRequest(tt.url, ctx); got != tt.wantOK {
				t.Errorf("ShouldBlockRequest = %v, want %v", got, tt.wantOK)
			}
		})
	}

	var nilRS *blocklist.RuleSet
	if rule, ok := nilRS.MatchBlockingRule("http://ads.example/", blocklist.MatchContext{}); ok || rule != "" {
		t.Errorf("nil RuleSet: got (%q, %v), want (\"\", false)", rule, ok)
	}
}

// Review finding: MatchesException dropped ctx.Method, so a
// method-restricted exception applied to every method.
func TestMatchesExceptionRespectsMethod(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("@@||api.example^$method=post")
	url := "http://api.example/v1"
	if !rs.MatchesException(url, blocklist.MatchContext{Method: "POST"}) {
		t.Error("POST should match $method=post exception")
	}
	if rs.MatchesException(url, blocklist.MatchContext{Method: "GET"}) {
		t.Error("GET must not match $method=post exception")
	}
}

// Review finding: Content-Type prefix match classified text/pingpong as ping.
func TestInferResourceTypePingContentTypeExact(t *testing.T) {
	for ct, want := range map[string]blocklist.ResourceType{
		"text/ping":                blocklist.ResourcePing,
		"Text/Ping; charset=utf-8": blocklist.ResourcePing,
		"text/pingpong":            0,
		"text/ping-extra":          0,
	} {
		req, _ := http.NewRequest("POST", "http://tracker.net/collect", nil)
		req.Header.Set("Content-Type", ct)
		if got := blocklist.InferResourceType(req); got != want {
			t.Errorf("Content-Type %q: got %d, want %d", ct, got, want)
		}
	}
}
