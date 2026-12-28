package main

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
)

// SEC-07: policies are relaxed only for ublproxy's own nonce, and only where
// the policy would otherwise block inline code.
func TestAllowNonceInPolicy(t *testing.T) {
	const n = "'nonce-N'"
	tests := []struct {
		name, policy, want string
	}{
		{
			name:   "reddit nonce-only script-src, inline styles already allowed",
			policy: "default-src 'none'; script-src 'nonce-abc'; style-src 'unsafe-inline'; img-src https://www.redditstatic.com",
			want:   "default-src 'none'; script-src 'nonce-abc' " + n + "; style-src 'unsafe-inline'; img-src https://www.redditstatic.com",
		},
		{
			name:   "github default-src none creates script-src and style-src",
			policy: "default-src 'none'; base-uri 'self'",
			want:   "default-src 'none'; base-uri 'self'; script-src 'none' " + n + "; style-src 'none' " + n,
		},
		{
			name:   "default-src with sources is copied, not widened",
			policy: "default-src 'self' https://cdn.example",
			want:   "default-src 'self' https://cdn.example; script-src 'self' https://cdn.example " + n + "; style-src 'self' https://cdn.example " + n,
		},
		{
			name:   "default-src allowing inline is left alone",
			policy: "default-src 'self' 'unsafe-inline'",
			want:   "default-src 'self' 'unsafe-inline'",
		},
		{
			name:   "youtube strict-dynamic with ignored unsafe-inline",
			policy: "base-uri 'self';object-src 'none';script-src 'nonce-yt' 'unsafe-inline' 'strict-dynamic' https: http: 'unsafe-eval'",
			want:   "base-uri 'self'; object-src 'none'; script-src 'nonce-yt' 'unsafe-inline' 'strict-dynamic' https: http: 'unsafe-eval' " + n,
		},
		{
			name:   "x unsafe-inline already disabled by a nonce",
			policy: "script-src 'self' 'nonce-x' 'unsafe-inline'",
			want:   "script-src 'self' 'nonce-x' 'unsafe-inline' " + n,
		},
		{
			name:   "hash also disables unsafe-inline",
			policy: "style-src 'unsafe-inline' 'sha256-abc='",
			want:   "style-src 'unsafe-inline' 'sha256-abc=' " + n,
		},
		{
			name:   "plain unsafe-inline must not get a nonce",
			policy: "script-src 'self' 'unsafe-inline'",
			want:   "script-src 'self' 'unsafe-inline'",
		},
		{
			name:   "strict-dynamic does not count for styles",
			policy: "style-src 'unsafe-inline' 'strict-dynamic'",
			want:   "style-src 'unsafe-inline' 'strict-dynamic'",
		},
		{
			name:   "both elem and plain directives get the nonce",
			policy: "script-src 'self'; script-src-elem 'self'",
			want:   "script-src 'self' " + n + "; script-src-elem 'self' " + n,
		},
		{
			name:   "none is replaced",
			policy: "script-src 'none'",
			want:   "script-src 'none' " + n,
		},
		{
			name:   "no script or style restriction is unchanged",
			policy: "frame-ancestors 'none'; upgrade-insecure-requests",
			want:   "frame-ancestors 'none'; upgrade-insecure-requests",
		},
		{
			name:   "directive names are case insensitive and whitespace tolerant",
			policy: "  SCRIPT-SRC   'self'\t;  ",
			want:   "SCRIPT-SRC   'self' " + n,
		},
		{
			// Browsers ignore a directive whose name isn't ASCII-only, so a
			// non-breaking space must not turn it into a real directive.
			name:   "non-ASCII whitespace keeps an ignored directive ignored",
			policy: "default-src 'none'; script-src\u00a0'unsafe-inline'",
			want:   "default-src 'none'; script-src\u00a0'unsafe-inline'; script-src 'none' " + n + "; style-src 'none' " + n,
		},
		{
			name:   "malformed nonce does not disable unsafe-inline",
			policy: "script-src 'unsafe-inline' 'nonce-'",
			want:   "script-src 'unsafe-inline' 'nonce-'",
		},
		{
			name:   "malformed hash does not disable unsafe-inline",
			policy: "script-src 'unsafe-inline' 'sha256-ab!c'",
			want:   "script-src 'unsafe-inline' 'sha256-ab!c'",
		},
		{
			name:   "unterminated nonce does not disable unsafe-inline",
			policy: "script-src 'unsafe-inline' 'nonce-abc",
			want:   "script-src 'unsafe-inline' 'nonce-abc",
		},
		{
			// Chromium ignores hashes whose base64 doesn't decode.
			name:   "undecodable hash does not disable unsafe-inline",
			policy: "script-src 'unsafe-inline' 'sha256-a'",
			want:   "script-src 'unsafe-inline' 'sha256-a'",
		},
		{
			name:   "decodable unpadded hash disables unsafe-inline",
			policy: "script-src 'unsafe-inline' 'sha256-abc'",
			want:   "script-src 'unsafe-inline' 'sha256-abc' " + n,
		},
		{
			// Chrome ignores a directive whose value isn't ASCII, so the
			// effective policy for scripts is default-src.
			name:   "non-ASCII value makes a directive ignored",
			policy: "default-src 'none'; script-src https://cdn.example/\u00e9",
			want:   "default-src 'none'; script-src https://cdn.example/\u00e9; script-src 'none' " + n + "; style-src 'none' " + n,
		},
		{
			name:   "elem-only directive also gets a fallback for older browsers",
			policy: "default-src 'none'; script-src-elem 'self'",
			want:   "default-src 'none'; script-src-elem 'self' " + n + "; script-src 'none' " + n + "; style-src 'none' " + n,
		},
		{
			name:   "duplicate directive: only the first one counts",
			policy: "script-src 'self'; script-src 'unsafe-inline'",
			want:   "script-src 'self' " + n + "; script-src 'unsafe-inline'",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := allowNonceInPolicy(tt.policy, "N", injectedKinds{script: true, style: true}); got != tt.want {
				t.Errorf("\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}

func TestAllowNonceInHeaderValueWithSeveralPolicies(t *testing.T) {
	got := allowNonceInHeaderValue("script-src 'self', style-src 'self'", "N", injectedKinds{script: true, style: true})
	want := "script-src 'self' 'nonce-N', style-src 'self' 'nonce-N'"
	if got != want {
		t.Errorf("\n got: %s\nwant: %s", got, want)
	}
}

// Policies that don't change are copied exactly, including leading
// non-ASCII whitespace that makes their first directive ignored.
func TestAllowNonceInHeaderValueKeepsUnchangedPolicies(t *testing.T) {
	value := "\u00a0script-src 'none'; report-uri /report, style-src 'none'"
	got := allowNonceInHeaderValue(value, "N", injectedKinds{script: true, style: true})
	want := "\u00a0script-src 'none'; report-uri /report, style-src 'none' 'nonce-N'"
	if got != want {
		t.Errorf("\n got: %q\nwant: %q", got, want)
	}
}

func TestAllowNonceInHeaders(t *testing.T) {
	h := http.Header{}
	h.Add("Content-Security-Policy", "require-trusted-types-for 'script'")
	h.Add("Content-Security-Policy", "script-src 'nonce-a'")
	// SEC-08: report-only policies must not report our code to the site.
	h.Add("Content-Security-Policy-Report-Only", "script-src 'self'; report-uri https://csp.example/r")

	allowNonceInHeaders(h, "N", injectedKinds{script: true, style: true})

	enforced := h.Values("Content-Security-Policy")
	if len(enforced) != 2 || enforced[0] != "require-trusted-types-for 'script'" ||
		enforced[1] != "script-src 'nonce-a' 'nonce-N'" {
		t.Errorf("enforced = %q", enforced)
	}
	ro := h.Get("Content-Security-Policy-Report-Only")
	if ro != "script-src 'self' 'nonce-N'; report-uri https://csp.example/r" {
		t.Errorf("report-only = %q", ro)
	}
}

func TestAllowNonceInMetaPolicies(t *testing.T) {
	body := []byte(`<html><head><META HTTP-EQUIV="Content-Security-Policy" content="script-src 'self'"><meta charset="utf-8"></head><body>content-security-policy</body></html>`)
	got := string(allowNonceInMetaPolicies(body, "N", injectedKinds{script: true, style: true}))
	if !strings.Contains(got, `content="script-src &#39;self&#39; &#39;nonce-N&#39;"`) {
		t.Errorf("meta policy not rewritten: %s", got)
	}
	if !strings.Contains(got, `<meta charset="utf-8"><`+`/head><body>content-security-policy</body>`) {
		t.Errorf("unrelated markup changed: %s", got)
	}
}

func TestAllowNonceInMetaPolicyKeepsOtherAttributes(t *testing.T) {
	body := []byte(`<meta id="site-csp" data-x='a"b' http-equiv=Content-Security-Policy content='script-src &apos;self&apos;' />`)
	got := string(allowNonceInMetaPolicies(body, "N", injectedKinds{script: true, style: true}))
	want := `<meta id="site-csp" data-x='a"b' http-equiv=Content-Security-Policy content="script-src &#39;self&#39; &#39;nonce-N&#39;" />`
	if got != want {
		t.Errorf("\n got: %s\nwant: %s", got, want)
	}

	// A policy that already allows inline code is copied byte for byte.
	same := []byte(`<meta id="site-csp" http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`)
	if got := allowNonceInMetaPolicies(same, "N", injectedKinds{script: true, style: true}); string(got) != string(same) {
		t.Errorf("unchanged policy rewritten: %s", got)
	}
}

// Browsers use the first of duplicate attributes, so the rewrite must too.
func TestAllowNonceInMetaPolicyDuplicateAttributes(t *testing.T) {
	body := []byte(`<meta http-equiv="Content-Security-Policy" content="script-src 'none'" content="script-src 'unsafe-inline'">`)
	got := string(allowNonceInMetaPolicies(body, "N", injectedKinds{script: true, style: true}))
	want := `<meta http-equiv="Content-Security-Policy" content="script-src &#39;none&#39; &#39;nonce-N&#39;" content="script-src 'unsafe-inline'">`
	if got != want {
		t.Errorf("\n got: %s\nwant: %s", got, want)
	}
	if hasMetaPolicy([]byte(`<meta http-equiv="refresh" http-equiv="Content-Security-Policy" content="x">`)) {
		t.Error("only the first http-equiv counts")
	}
}

func TestHasMetaPolicyEntityEncodedName(t *testing.T) {
	body := []byte(`<meta http-equiv="Content-Security-Polic&#121;" content="style-src 'none'">`)
	if !hasMetaPolicy(body) {
		t.Fatal("entity-encoded policy name should be detected")
	}
	if got := string(allowNonceInMetaPolicies(body, "N", injectedKinds{script: true, style: true})); !strings.Contains(got, "&#39;nonce-N&#39;") {
		t.Errorf("entity-encoded policy not rewritten: %s", got)
	}
}

func TestHasMetaPolicy(t *testing.T) {
	if !hasMetaPolicy([]byte(`<meta http-equiv="content-security-policy" content="x">`)) {
		t.Error("expected meta policy")
	}
	if hasMetaPolicy([]byte(`<p>content-security-policy</p>`)) {
		t.Error("text mentioning the header is not a policy")
	}
}

var nonceAttrRe = regexp.MustCompile(`<(?:script|style) nonce="([^"]+)">`)

func cspPage(header http.Header, body string) *http.Response {
	header.Set("Content-Type", "text/html")
	return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

// SEC-07, FLT-02, FLT-03: injected style and scriptlets carry a nonce that the
// rewritten policy allows.
func TestElementHidingAddsNonceUnderStrictPolicy(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad")
	rs.AddLine("example.com##+js(nowebrtc)")
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("Content-Security-Policy-Report-Only", "style-src 'self'")
	resp := cspPage(h, `<html><head></head><body><div class="ad"></div></body></html>`)

	modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}
	matches := nonceAttrRe.FindAllStringSubmatch(string(modified), -1)
	if len(matches) != 2 {
		t.Fatalf("expected nonce on style and script, got %d in %s", len(matches), modified)
	}
	nonce := matches[0][1]
	if matches[1][1] != nonce {
		t.Error("style and script should share one nonce")
	}
	want := "default-src 'none'; script-src 'none' 'nonce-" + nonce + "'; style-src 'none' 'nonce-" + nonce + "'"
	if got := resp.Header.Get("Content-Security-Policy"); got != want {
		t.Errorf("CSP = %q, want %q", got, want)
	}
	if got := resp.Header.Get("Content-Security-Policy-Report-Only"); got != "style-src 'self' 'nonce-"+nonce+"'" {
		t.Errorf("report-only = %q", got)
	}

	// A fresh nonce per response.
	resp2 := cspPage(http.Header{"Content-Security-Policy": {"default-src 'none'"}},
		`<html><head></head><body><div class="ad"></div></body></html>`)
	modified2, _ := p.applyElementHiding(resp2, "example.com", "127.0.0.1")
	if m := nonceAttrRe.FindStringSubmatch(string(modified2)); m == nil || m[1] == nonce {
		t.Error("expected a different nonce for a second response")
	}
}

func TestElementHidingRewritesMetaPolicy(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad")
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	resp := cspPage(http.Header{}, `<html><head><meta http-equiv="Content-Security-Policy" content="style-src 'self'"></head><body><div class="ad"></div></body></html>`)
	modified, _ := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	m := nonceAttrRe.FindStringSubmatch(string(modified))
	if m == nil {
		t.Fatalf("expected nonce on style: %s", modified)
	}
	if !strings.Contains(string(modified), `content="style-src &#39;self&#39; &#39;nonce-`+m[1]+`&#39;"`) {
		t.Errorf("meta policy should allow the nonce: %s", modified)
	}
}

// Without any policy the output stays exactly as before: no nonce attribute.
func TestElementHidingWithoutPolicyHasNoNonce(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad")
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	resp := cspPage(http.Header{}, `<html><head></head><body><div class="ad"></div></body></html>`)
	modified, _ := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !strings.Contains(string(modified), "<style>") || strings.Contains(string(modified), "nonce") {
		t.Errorf("expected plain style tag: %s", modified)
	}
	if len(resp.Header.Values("Content-Security-Policy")) != 0 {
		t.Error("no policy should be added")
	}
}

// When nothing is injected, the site's policy is left untouched.
func TestElementHidingLeavesPolicyWhenNothingInjected(t *testing.T) {
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(blocklist.NewRuleSet())
	resp := cspPage(http.Header{"Content-Security-Policy": {"script-src 'self'"}},
		`<html><head></head><body></body></html>`)
	p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if got := resp.Header.Get("Content-Security-Policy"); got != "script-src 'self'" {
		t.Errorf("policy changed to %q", got)
	}
}

// A $csp rule from a filter list restricts the site, not ublproxy's scriptlets.
func TestCSPRuleStillAllowsScriptlets(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("||example.com^$csp=script-src 'self'")
	rs.AddLine("example.com##+js(nowebrtc)")
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	resp := cspPage(http.Header{}, `<html><head></head><body></body></html>`)
	ctx := blocklist.MatchContext{PageDomain: "example.com", ResourceType: blocklist.ResourceDocument}
	p.applyModifierHeaders(resp, "127.0.0.1", "https://example.com/", ctx)
	modified, _ := p.applyElementHiding(resp, "example.com", "127.0.0.1")

	m := nonceAttrRe.FindStringSubmatch(string(modified))
	if m == nil {
		t.Fatalf("expected nonce on scriptlet: %s", modified)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != "script-src 'self' 'nonce-"+m[1]+"'" {
		t.Errorf("CSP = %q", got)
	}
}
