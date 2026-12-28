package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"ublproxy/internal/blocklist"
)

// SEC-09: pages must not be able to tell ublproxy users apart, so filtered
// responses carry nothing that names ublproxy, reveals the portal or shows
// whether the visitor is signed in.

const detectabilityPage = `<html><head><title>T</title>` +
	`<script src="https://ads.tracker.com/serve.js"></script>` +
	`</head><body>` +
	`<div class="ad-banner">Ad</div>` +
	`<iframe src="https://ads.tracker.com/frame.html"></iframe>` +
	`<p>Content</p>` +
	`</body></html>`

const detectabilityPortal = "https://portal.example:8443"

func detectabilityRules() *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	rs.AddLine("||ads.tracker.com^")
	rs.AddLine("##.ad-banner")
	return rs
}

func detectabilityUpstream(page string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(page))
	})
}

// assertUndetectable fails if a response names ublproxy or the portal.
func assertUndetectable(t *testing.T, label string, h http.Header, body []byte) {
	t.Helper()
	for name, values := range h {
		if strings.Contains(strings.ToLower(name+": "+strings.Join(values, ",")), "ublproxy") {
			t.Errorf("%s: response header identifies ublproxy: %s: %v", label, name, values)
		}
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "ublproxy") {
		t.Errorf("%s: body identifies ublproxy:\n%s", label, body)
	}
	if strings.Contains(lower, "portal.example") {
		t.Errorf("%s: body reveals the portal address:\n%s", label, body)
	}
}

type fetchFunc func(t *testing.T) (http.Header, []byte)

// assertGuestMatchesSignedIn fetches the same page as a guest and as a
// signed-in user with no personal rules; the responses must be identical.
func assertGuestMatchesSignedIn(t *testing.T, sessions *sessionMap, fetch fetchFunc) {
	t.Helper()
	sessions.Delete("127.0.0.1")
	guestHeader, guestBody := fetch(t)
	sessions.Set("127.0.0.1", sessionEntry{Token: "secret-token", CredentialID: "cred-1"})
	userHeader, userBody := fetch(t)

	assertUndetectable(t, "guest", guestHeader, guestBody)
	assertUndetectable(t, "signed in", userHeader, userBody)
	if string(guestBody) != string(userBody) {
		t.Errorf("signed-in body differs from guest body\nguest:  %s\nsigned: %s", guestBody, userBody)
	}
	for _, name := range []string{"Content-Security-Policy", "Content-Length", "Content-Encoding", "ETag"} {
		if guestHeader.Get(name) != userHeader.Get(name) {
			t.Errorf("%s differs: guest %q, signed in %q", name, guestHeader.Get(name), userHeader.Get(name))
		}
	}
}

func TestSEC09ExplicitProxyUndetectable(t *testing.T) {
	for _, tc := range []struct{ name, page string }{
		{"filtered page", detectabilityPage},
		{"page without matches", `<html><head></head><body><p>Plain</p></body></html>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := startTestEnv(t, detectabilityUpstream(tc.page), detectabilityRules())
			env.handler.sessions = newSessionMap()
			env.handler.portalOrigin = detectabilityPortal

			// Desktop browsers reach the proxy over TLS; that path used to
			// add the picker, so test it alongside the plain HTTP proxy.
			tlsProxy := httptest.NewTLSServer(env.handler)
			t.Cleanup(tlsProxy.Close)
			proxyURL, _ := url.Parse(tlsProxy.URL)
			roots := env.caPool.Clone()
			roots.AddCert(tlsProxy.Certificate())
			tlsClient := &http.Client{Transport: &http.Transport{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{RootCAs: roots},
			}}

			for _, c := range []struct {
				client *http.Client
				base   string
			}{
				{tlsClient, env.httpsURL},
				{tlsClient, env.httpURL},
				{env.httpClient(t), env.httpsURL},
				{env.httpClient(t), env.httpURL},
			} {
				client, base := c.client, c.base
				assertGuestMatchesSignedIn(t, env.handler.sessions, func(t *testing.T) (http.Header, []byte) {
					resp, err := client.Get(base + "/page.html")
					if err != nil {
						t.Fatalf("GET: %v", err)
					}
					defer resp.Body.Close()
					body, _ := io.ReadAll(resp.Body)
					return resp.Header, body
				})
			}
		})
	}
}

func TestSEC09TransparentProxyUndetectable(t *testing.T) {
	env := startTransparentTestEnv(t, detectabilityUpstream(detectabilityPage), detectabilityRules())
	env.proxy.sessions = newSessionMap()
	env.proxy.portalOrigin = detectabilityPortal

	sniHost := "test.example.com"
	upstreamAddr := env.upstream.Listener.Addr().String()
	_, upstreamPort, _ := net.SplitHostPort(upstreamAddr)
	env.proxy.transport.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
		if h, _, _ := net.SplitHostPort(addr); h == sniHost {
			return net.DialTimeout(network, upstreamAddr, 5*time.Second)
		}
		return net.DialTimeout(network, addr, 5*time.Second)
	}
	env.serveTransparentHTTPS(t)

	assertGuestMatchesSignedIn(t, env.proxy.sessions, func(t *testing.T) (http.Header, []byte) {
		conn, err := net.DialTimeout("tcp", env.proxyListener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		tlsConn := tls.Client(conn, &tls.Config{ServerName: sniHost, RootCAs: env.caPool})
		defer tlsConn.Close()

		req, _ := http.NewRequest("GET", fmt.Sprintf("https://%s:%s/page.html", sniHost, upstreamPort), nil)
		if err := req.Write(tlsConn); err != nil {
			t.Fatalf("write request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.Header, body
	})
}

// SEC-09, SEC-07: signing in alone must not make ublproxy touch a page, so a
// strict policy reaches the browser exactly as the site sent it.
func TestSEC09SignedInWithoutRulesLeavesPageAlone(t *testing.T) {
	sm := newSessionMap()
	sm.Set("127.0.0.1", sessionEntry{Token: "secret-token", CredentialID: "cred-1"})
	p := &proxyHandler{sessions: sm, portalOrigin: detectabilityPortal}

	const policy = "script-src 'self'"
	resp := &http.Response{
		StatusCode: 200,
		Header: http.Header{
			"Content-Type":            {"text/html"},
			"Content-Security-Policy": {policy},
		},
		Body: io.NopCloser(strings.NewReader(`<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self'"></head><body></body></html>`)),
	}
	if modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1"); stats.Modified || modified != nil {
		t.Fatalf("page without rules was modified for a signed-in user:\n%s", modified)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != policy {
		t.Errorf("policy = %q, want %q", got, policy)
	}
}

// SEC-09: the portal no longer serves a picker script to other origins.
func TestSEC09NoPublicPickerAsset(t *testing.T) {
	api := testAPI(t)
	rec := doRequest(t, api, "GET", "/api/picker.js", nil, "")
	if rec.Code == http.StatusOK {
		t.Errorf("/api/picker.js still served: %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("/api/picker.js must not be readable by other origins")
	}
}

// SEC-05: the bytes on either side of a removed element must not join into
// new markup ("<" + "img onerror=...") or a different character reference
// ("&am" + "p;"): the page must read as if the element had been removed.
func TestStrippingDoesNotJoinNeighbouringText(t *testing.T) {
	p := newProxyHandler(nil, nil)
	p.baselineRules.Store(detectabilityRules())
	sc := srcBlockContext{scheme: "https", host: "page.com", proxy: p}
	const ad = `<script src="https://ads.tracker.com/a.js"></script>`

	for _, tc := range []struct{ before, after string }{
		{"a<", `img src=x onerror="alert(1)">`},
		{"a<", `!-- c -->x`},
		{"a<", `/p>x`},
		{"a<", `?x>y`},
		{"a<", `svg onload=alert(1)>`},
		{"&am", "p;"},
		{"&amp", ";"},
		{"&", "lt;"},
		{"&#3", "8;"},
		{"&#x2", "6;"},
		{"&am", ad + "p;"},
		{"a\r", "\nb"},
		{"&#" + strings.Repeat("0", 40) + "65", "1;"},
		{"&#x" + strings.Repeat("0", 40) + "4", "1;"},
		{"&#13", "\nb"},
		{"&#xD", "\nb"},
		{"&#" + strings.Repeat("0", 40) + "6", ad + "5;"},
	} {
		page := "<p>" + tc.before + ad + tc.after + "</p>"
		out, n := stripBlockedResources([]byte(page), sc)
		if n == 0 {
			t.Fatalf("%q: nothing stripped", page)
		}
		// What the page reads as with the blocked elements taken out of
		// the token stream, which is how the original parses.
		want := pageText(t, page, true)
		if got := pageText(t, string(out), false); got != want {
			t.Errorf("%q: text = %q, want %q (output %q)", page, got, want, out)
		}
	}
}

// pageText returns the decoded text of a page and fails on any tag other
// than <p> or comment other than the empty placeholder for a removed element.
// With skipScripts, script elements and their contents are left out.
func pageText(t *testing.T, page string, skipScripts bool) string {
	t.Helper()
	var text strings.Builder
	inScript := false
	z := html.NewTokenizer(strings.NewReader(page))
	for tt := z.Next(); tt != html.ErrorToken; tt = z.Next() {
		name, _ := z.TagName()
		switch {
		case skipScripts && string(name) == "script":
			inScript = tt == html.StartTagToken
		case inScript:
		case tt == html.TextToken:
			text.Write(z.Text())
		case tt == html.CommentToken && len(z.Text()) == 0:
		case string(name) != "p":
			t.Errorf("unexpected %v %q in %q", tt, name, page)
		}
	}
	return text.String()
}

// SEC-05: inside SVG, "]]>" closes a CDATA section that only the full parser
// tracks. Stripping must not rewrite it, or the rest of the page would be
// swallowed as CDATA text.
func TestStrippingKeepsForeignCDATAClosed(t *testing.T) {
	p := newProxyHandler(nil, nil)
	p.baselineRules.Store(detectabilityRules())
	sc := srcBlockContext{scheme: "https", host: "page.com", proxy: p}
	page := `<svg><text><![CDATA[a>b]]><script src="https://ads.tracker.com/a.js"></script></text></svg><p>Content</p>`
	out, _ := stripBlockedResources([]byte(page), sc)

	doc, err := html.Parse(strings.NewReader(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "p" {
			found = true
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if !found {
		t.Errorf("paragraph after the SVG was swallowed: %s", out)
	}
}
