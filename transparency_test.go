package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"ublproxy/internal/blocklist"
)

// Issue #46: compare a controlled origin reached directly with the same
// origin reached through interception. Everything is local and generated:
// no public sites, no fingerprint imitation, verified TLS on both hops.

type transparencyCase struct {
	mode     string
	upH2     bool
	downH2   bool
	subtestN string
}

// transparencyMatrix is #43's matrix: CONNECT and transparent TLS, each with
// HTTP/1.1 and HTTP/2 negotiated independently upstream and downstream.
func transparencyMatrix() []transparencyCase {
	var cases []transparencyCase
	for _, mode := range []string{"connect", "transparent"} {
		for _, up := range []bool{false, true} {
			for _, down := range []bool{false, true} {
				cases = append(cases, transparencyCase{mode, up, down, fmt.Sprintf("%s/upstream_h2=%t/downstream_h2=%t", mode, up, down)})
			}
		}
	}
	return cases
}

// exchange is one request and everything the client observed for it.
type exchange struct {
	resp  *http.Response
	body  []byte
	early []int // informational (1xx) status codes before the final response
	err   error
}

// dialProxyHost opens an intercepted TLS connection for host, through CONNECT
// or with host as SNI in transparent mode.
func dialProxyHost(t *testing.T, e *interceptedEnv, host string, h2 bool) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", e.address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	var tunnel net.Conn = raw
	if e.mode == "connect" {
		tunnel = &earlyHelloConn{Conn: raw, target: net.JoinHostPort(host, "443")}
	}
	return clientTLS(t, tunnel, e.roots, host, h2)
}

// dialDirect opens a TLS connection straight to the controlled origin.
func dialDirect(t *testing.T, e *interceptedEnv, h2 bool) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", e.upstream.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	roots := x509.NewCertPool()
	roots.AddCert(e.upstream.Certificate())
	return clientTLS(t, raw, roots, "127.0.0.1", h2)
}

func clientTLS(t *testing.T, conn net.Conn, roots *x509.CertPool, serverName string, h2 bool) *tls.Conn {
	t.Helper()
	protocols := []string{"http/1.1"}
	if h2 {
		protocols = []string{"h2", "http/1.1"}
	}
	c := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: serverName, NextProtos: protocols})
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return c
}

// roundTrip sends req on conn with the negotiated protocol and records 1xx
// responses. The client never adds headers of its own: callers set them.
func roundTrip(t *testing.T, conn *tls.Conn, req *http.Request) exchange {
	t.Helper()
	var ex exchange
	var mu sync.Mutex
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		tr := &http.Transport{
			Protocols:          protocols,
			DisableCompression: true,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return conn, nil
			},
		}
		t.Cleanup(tr.CloseIdleConnections)
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
			mu.Lock()
			ex.early = append(ex.early, code)
			mu.Unlock()
			return nil
		}}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		ex.resp, ex.err = tr.RoundTrip(req)
	} else {
		reader := bufio.NewReader(conn)
		if ex.err = req.Write(conn); ex.err == nil {
			for {
				ex.resp, ex.err = http.ReadResponse(reader, req)
				if ex.err != nil || ex.resp.StatusCode < 100 || ex.resp.StatusCode >= 200 || ex.resp.StatusCode == http.StatusSwitchingProtocols {
					break
				}
				ex.early = append(ex.early, ex.resp.StatusCode)
			}
		}
	}
	if ex.err != nil {
		return ex
	}
	ex.body, ex.err = io.ReadAll(ex.resp.Body)
	ex.resp.Body.Close()
	return ex
}

func browserRequest(t *testing.T, host, path string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+host+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (fixture)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	return req
}

// compareDirectAndProxied runs the same request directly and through the
// proxy, using the downstream protocol for both client connections.
func compareDirectAndProxied(t *testing.T, env *interceptedEnv, tc transparencyCase, build func() *http.Request) (direct, proxied exchange) {
	t.Helper()
	direct = roundTrip(t, dialDirect(t, env, tc.downH2), build())
	if direct.err != nil {
		t.Fatalf("direct: %v", direct.err)
	}
	proxied = roundTrip(t, dialProxyHost(t, env, build().URL.Hostname(), tc.downH2), build())
	if proxied.err != nil {
		t.Fatalf("proxied: %v", proxied.err)
	}
	return direct, proxied
}

func headerDiff(direct, proxied http.Header) []string {
	keys := map[string]bool{}
	for k := range direct {
		keys[k] = true
	}
	for k := range proxied {
		keys[k] = true
	}
	var diffs []string
	for k := range keys {
		if !reflect.DeepEqual(direct[k], proxied[k]) {
			diffs = append(diffs, fmt.Sprintf("%s: direct %q, proxied %q", k, direct[k], proxied[k]))
		}
	}
	sort.Strings(diffs)
	return diffs
}

// listsWithoutMatches loads every kind of rule the fixture page could meet,
// none of which matches it: host, path, generic and site cosmetic rules.
func listsWithoutMatches() *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	for _, line := range []string{
		"||ads.example.net^",
		"/ads/tracking.js",
		"##.banner-ad",
		"example.com##.advert",
	} {
		rs.AddLine(line)
	}
	return rs
}

func compressFixture(t *testing.T, encoding string, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch encoding {
	case "identity":
		return body
	case "gzip":
		w, _ = gzip.NewWriterLevel(&b, gzip.BestCompression)
	case "br":
		w = brotli.NewWriterLevel(&b, brotli.BestCompression)
	case "zstd":
		var err error
		w, err = zstd.NewWriter(&b, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
		if err != nil {
			t.Fatal(err)
		}
	}
	w.Write(body)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func unmatchedPage() []byte {
	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self'"><title>Fixture</title></head><body>`)
	for i := range 200 {
		fmt.Fprintf(&b, `<p class="content-%d">Paragraph %d keeps the page realistic.</p>`, i%7, i)
	}
	// An <img> is never stripped, so a blocked image URL is left to request
	// blocking and the markup stays as the site wrote it.
	b.WriteString(`<script src="/app.js"></script><img src="https://ads.example.net/pixel.gif"></body></html>`)
	return []byte(b.String())
}

// INT-02, SEC-07, SEC-09, #46: with lists loaded but no rule matching the
// page, the client receives the origin's exact representation: bytes,
// compression, validators, Vary and policies.
func TestTransparencyUnmodifiedHTMLMatchesDirect(t *testing.T) {
	page := unmatchedPage()
	for _, tc := range transparencyMatrix() {
		for _, encoding := range []string{"identity", "gzip", "br", "zstd"} {
			t.Run(tc.subtestN+"/"+encoding, func(t *testing.T) {
				wire := compressFixture(t, encoding, page)
				env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					h := w.Header()
					h.Set("Content-Type", "text/html; charset=utf-8")
					if encoding != "identity" {
						h.Set("Content-Encoding", encoding)
					}
					h.Set("Content-Length", strconv.Itoa(len(wire)))
					h.Set("Date", "Tue, 29 Dec 2026 10:00:00 GMT")
					h.Set("ETag", `"fixture-v1"`)
					h.Set("Last-Modified", "Mon, 28 Dec 2026 10:00:00 GMT")
					h.Set("Accept-Ranges", "bytes")
					h.Set("Cache-Control", "max-age=60")
					h.Set("Vary", "Origin")
					h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'")
					h.Set("Content-Security-Policy-Report-Only", "script-src 'self'; report-uri /csp")
					w.Write(wire)
				}), listsWithoutMatches())
				direct, proxied := compareDirectAndProxied(t, env, tc, func() *http.Request {
					return browserRequest(t, "example.com", "/page")
				})
				if direct.resp.StatusCode != proxied.resp.StatusCode {
					t.Errorf("status: direct %d, proxied %d", direct.resp.StatusCode, proxied.resp.StatusCode)
				}
				for _, d := range headerDiff(direct.resp.Header, proxied.resp.Header) {
					t.Errorf("header %s", d)
				}
				if !bytes.Equal(direct.body, proxied.body) {
					t.Errorf("body bytes differ: direct %d bytes, proxied %d bytes", len(direct.body), len(proxied.body))
				}
			})
		}
	}
}

// INT-02, BRW-03, #46: an unmodified HTML page that arrives slowly reaches
// the client as it arrives instead of after the origin finishes.
func TestTransparencyUnmodifiedHTMLStreams(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			release := make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			const head = "<!doctype html><html><head><title>stream</title>"
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				io.WriteString(w, head)
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-time.After(3 * time.Second):
				}
				io.WriteString(w, "</head><body>rest</body></html>")
			}), listsWithoutMatches())
			conn := dialProxyHost(t, env, "example.com", tc.downH2)
			first := make(chan string, 1)
			go func() {
				ex := exchange{}
				req := browserRequest(t, "example.com", "/slow")
				// Read only the first bytes; the body is still open upstream.
				if conn.ConnectionState().NegotiatedProtocol == "h2" {
					tr := interceptedHTTP2Transport(t, conn)
					ex.resp, ex.err = tr.RoundTrip(req)
				} else {
					if ex.err = req.Write(conn); ex.err == nil {
						ex.resp, ex.err = http.ReadResponse(bufio.NewReader(conn), req)
					}
				}
				if ex.err != nil {
					first <- "error: " + ex.err.Error()
					return
				}
				buf := make([]byte, len(head))
				n, _ := io.ReadFull(ex.resp.Body, buf)
				first <- string(buf[:n])
			}()
			select {
			case got := <-first:
				if got != head {
					t.Errorf("first bytes = %q, want %q", got, head)
				}
			case <-time.After(time.Second):
				t.Error("no bytes reached the client while the origin was still sending")
			}
			once.Do(func() { close(release) })
		})
	}
}

// RFC 9110 sections 7.6.1 and 10.1.4, SEC-09, #46: the origin sees the
// client's end-to-end request headers and nothing the proxy invented.
func TestTransparencyRequestHeaders(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			seen := make(chan http.Header, 2)
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.Header.Clone()
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, "{}")
			}), blocklist.NewRuleSet())
			build := func() *http.Request {
				req := browserRequest(t, "example.com", "/api")
				// A client may legitimately send no User-Agent at all.
				req.Header["User-Agent"] = []string{""}
				req.Header.Set("X-End-To-End", "kept")
				// gRPC and similar clients announce trailer support.
				req.Header.Set("TE", "trailers")
				if !tc.downH2 {
					// HTTP/2 has no Connection header; HTTP/1.1 can nominate
					// additional hop-by-hop fields with it.
					req.Header.Set("Connection", "keep-alive, X-Hop-Only")
					req.Header.Set("X-Hop-Only", "for-the-first-hop")
				}
				return req
			}
			compareDirectAndProxied(t, env, tc, build)
			direct, proxied := <-seen, <-seen
			if got := proxied.Values("User-Agent"); len(got) != 0 || len(direct.Values("User-Agent")) != 0 {
				t.Errorf("User-Agent: direct %q, proxied %q", direct.Values("User-Agent"), got)
			}
			if proxied.Get("X-End-To-End") != "kept" {
				t.Error("end-to-end header was not forwarded")
			}
			if direct.Get("Te") != "trailers" || proxied.Get("Te") != "trailers" {
				t.Errorf("TE: direct %q, proxied %q", direct.Get("Te"), proxied.Get("Te"))
			}
			if !tc.downH2 && proxied.Get("X-Hop-Only") != "" {
				t.Errorf("Connection-nominated header forwarded upstream: %q", proxied.Get("X-Hop-Only"))
			}
			for _, name := range []string{"Via", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"} {
				if proxied.Get(name) != "" {
					t.Errorf("proxy added %s: %q", name, proxied.Get(name))
				}
			}
		})
	}
}

// RFC 9110 sections 6.5 and 7.6.1, #46: responses keep their trailers, gain
// no Content-Type the origin left out, and lose Connection-nominated fields.
func TestTransparencyResponseHeaders(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := w.Header()
				switch r.URL.Path {
				case "/trailers":
					h.Set("Content-Type", "application/octet-stream")
					h.Set("Trailer", "X-Checksum")
					io.WriteString(w, "payload")
					w.(http.Flusher).Flush()
					h.Set("X-Checksum", "abc123")
				case "/untyped":
					// The origin deliberately sends neither Content-Type nor
					// Date; nosniff tells the browser not to guess.
					h["Content-Type"] = nil
					h["Date"] = nil
					h.Set("X-Content-Type-Options", "nosniff")
					io.WriteString(w, "<b>plain bytes</b>")
				case "/hop":
					h.Set("Content-Type", "text/plain")
					h.Set("Connection", "X-Resp-Hop")
					h.Set("X-Resp-Hop", "first-hop-only")
					io.WriteString(w, "ok")
				}
			}), blocklist.NewRuleSet())

			direct, proxied := compareDirectAndProxied(t, env, tc, func() *http.Request {
				req := browserRequest(t, "example.com", "/trailers")
				req.Header.Set("TE", "trailers")
				return req
			})
			if direct.resp.Trailer.Get("X-Checksum") != "abc123" || proxied.resp.Trailer.Get("X-Checksum") != "abc123" {
				t.Errorf("trailer: direct %q, proxied %q", direct.resp.Trailer.Get("X-Checksum"), proxied.resp.Trailer.Get("X-Checksum"))
			}

			direct, proxied = compareDirectAndProxied(t, env, tc, func() *http.Request {
				return browserRequest(t, "example.com", "/untyped")
			})
			// Date is not checked: RFC 9110 section 6.6.1 requires a forwarding
			// recipient with a clock to add one. Nothing licenses a sniffed type.
			if _, ok := direct.resp.Header["Content-Type"]; ok {
				t.Fatal("fixture origin sent Content-Type")
			}
			if v, ok := proxied.resp.Header["Content-Type"]; ok {
				t.Errorf("proxy synthesized Content-Type: %q", v)
			}

			if !tc.upH2 {
				// HTTP/2 origins cannot send Connection; the case is HTTP/1.1 only.
				_, proxied = compareDirectAndProxied(t, env, tc, func() *http.Request {
					return browserRequest(t, "example.com", "/hop")
				})
				if v := proxied.resp.Header.Get("X-Resp-Hop"); v != "" {
					t.Errorf("Connection-nominated response header forwarded: %q", v)
				}
			}
		})
	}
}

// RFC 9110 section 15.2 and RFC 8297, #46: a proxy forwards 1xx responses it
// did not request, such as 103 Early Hints.
func TestTransparencyEarlyHints(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Link", "</style.css>; rel=preload; as=style")
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Set("Content-Type", "text/plain")
				io.WriteString(w, "final")
			}), blocklist.NewRuleSet())
			direct, proxied := compareDirectAndProxied(t, env, tc, func() *http.Request {
				return browserRequest(t, "example.com", "/hints")
			})
			if !reflect.DeepEqual(direct.early, []int{103}) || !reflect.DeepEqual(proxied.early, direct.early) {
				t.Errorf("informational responses: direct %v, proxied %v", direct.early, proxied.early)
			}
		})
	}
}

// FLT-02, #46: a browser holding a validator for a page that was not
// filtered when cached must not be told to reuse it once a rule now applies.
// Decision-dependent: see the #46 report for the options.
func TestTransparencyRevalidationAfterRuleChange(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"v1"`)
				if r.Header.Get("If-None-Match") == `"v1"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				io.WriteString(w, `<html><head></head><body><div class="late">promo</div>content</body></html>`)
			}), blocklist.NewRuleSet())

			// Cached while nothing applied: the validator is the origin's.
			first := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), browserRequest(t, "example.com", "/"))
			if first.err != nil || first.resp.Header.Get("ETag") != `"v1"` {
				t.Fatalf("fixture: first response %v, ETag %q", first.err, first.resp.Header.Get("ETag"))
			}

			changed := blocklist.NewRuleSet()
			changed.AddLine("example.com##.late")
			env.proxy.baselineRules.Store(changed)

			req := browserRequest(t, "example.com", "/")
			req.Header.Set("If-None-Match", `"v1"`)
			again := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
			if again.err != nil {
				t.Fatal(again.err)
			}
			if again.resp.StatusCode == http.StatusNotModified || !strings.Contains(string(again.body), ".late") {
				t.Errorf("after the rule change the client got %d and kept its unfiltered copy", again.resp.StatusCode)
			}
		})
	}
}

// Selective-interception measurement (#46 architect decision). It runs only
// on synthetic fixtures and changes nothing at runtime: no history is kept
// and live interception and passthrough decisions are untouched.
//
// Pre-decryption categories use only what the proxy knows before TLS is
// decrypted: the client's address (and so its rules) and the host from
// CONNECT or SNI. Observed categories compare a real intercepted fetch with
// a direct fetch of the same fixture.

const (
	preBlocked     = "blocked before decryption"
	prePassthrough = "explicit passthrough"
	preHostScoped  = "eligible (host-scoped rules)"
	preInspect     = "needs inspection"

	obsNotFetched  = "not inspected"
	obsBlocked     = "blocked after inspection"
	obsWire        = "unchanged on the wire"
	obsContentOnly = "same content, representation changed"
	obsModified    = "content modified"
)

// preDecryptionCategory reports whether a host could be passed through
// without losing filtering, judged before decryption. "Host-scoped" ignores
// that a page on an unnamed host can still embed resources other rules
// block; the strict reading counts that page as needing inspection, which
// leaves only an empty rule set eligible.
func preDecryptionCategory(p *proxyHandler, clientIP, host string) string {
	if _, blocked := p.hostBlockingDecision(clientIP, host); blocked {
		return preBlocked
	}
	if _, excepted := p.passthroughDecision(clientIP, host); excepted {
		return prePassthrough
	}
	for _, rs := range []*blocklist.RuleSet{p.getBaselineRules(), p.getUserRules(p.credentialForIP(clientIP))} {
		if rs == nil {
			continue
		}
		// Path and option rules can match some URL on any host.
		if rs.RuleCount() > 0 {
			return preInspect
		}
		if eh := rs.ElementHidingForDomain(host); eh != nil && len(eh.Selectors) > 0 {
			return preInspect
		}
		if len(rs.ScriptletsForDomain(host)) > 0 {
			return preInspect
		}
	}
	return preHostScoped
}

func strictlyEligible(p *proxyHandler, clientIP string) bool {
	for _, rs := range []*blocklist.RuleSet{p.getBaselineRules(), p.getUserRules(p.credentialForIP(clientIP))} {
		if rs.HostCount() > 0 || rs.RuleCount() > 0 || len(rs.AllSourceEntries()) > 0 {
			return false
		}
	}
	return true
}

type eligibilityFixture struct {
	host, path, contentType, encoding, body string
}

func eligibilityFixtures() []eligibilityFixture {
	return []eligibilityFixture{
		// The page's own host has no named rule, but it embeds a third-party
		// script from a host-blocked tracker.
		{"news.test", "/", "text/html", "identity", `<html><head></head><body><div class="promo">promo</div><p>news</p><script src="https://ads.tracker.test/ad.js"></script></body></html>`},
		{"blog.test", "/", "text/html", "gzip", `<html><head></head><body><p>blog</p></body></html>`},
		{"shop.test", "/", "text/html", "identity", `<html><head></head><body><div class="sponsored">sponsored</div><p>shop</p></body></html>`},
		{"cdn.test", "/lib.js", "application/javascript", "identity", `console.log("lib")`},
		{"cdn.test", "/banner/ad.js", "application/javascript", "identity", `console.log("banner")`},
		{"ads.tracker.test", "/ad.js", "application/javascript", "identity", `console.log("ad")`},
		{"metrics.test", "/p.gif", "image/gif", "identity", "GIF89a"},
		{"bank.test", "/", "text/html", "identity", `<html><head></head><body>bank</body></html>`},
	}
}

type eligibilityScenario struct {
	name     string
	baseline []string
	personal []string // applied to a signed-in device
	signedIn bool
}

func eligibilityScenarios() []eligibilityScenario {
	hostOnly := []string{"||ads.tracker.test^", "0.0.0.0 metrics.test"}
	return []eligibilityScenario{
		{name: "empty"},
		{name: "host-only", baseline: hostOnly},
		{name: "mixed", baseline: append(append([]string{}, hostOnly...), "/banner/*", "##.sponsored", "news.test##.promo", "@@||bank.test^")},
		{name: "personal/signed-in", baseline: hostOnly, personal: []string{"shop.test##.sponsored", "@@||bank.test^", "||cdn.test/banner/"}, signedIn: true},
		{name: "personal/guest", baseline: hostOnly, personal: []string{"shop.test##.sponsored", "@@||bank.test^", "||cdn.test/banner/"}},
	}
}

func decodeFixtureBody(t *testing.T, encoding string, body []byte) []byte {
	t.Helper()
	var r io.Reader
	switch encoding {
	case "", "identity":
		return body
	case "gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r = gz
	case "br":
		r = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		r = zr
	}
	decoded, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

type eligibilityRow struct {
	fixture        string
	pre            string
	observed       string
	strictEligible bool
}

func measureEligibility(t *testing.T, tc transparencyCase, sc eligibilityScenario) []eligibilityRow {
	t.Helper()
	fixtures := eligibilityFixtures()
	baseline := blocklist.NewRuleSet()
	for _, line := range sc.baseline {
		baseline.AddLine(line)
	}
	env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, f := range fixtures {
			if f.host == r.Host && f.path == r.URL.Path {
				wire := compressFixture(t, f.encoding, []byte(f.body))
				w.Header().Set("Content-Type", f.contentType)
				if f.encoding != "identity" {
					w.Header().Set("Content-Encoding", f.encoding)
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
				w.Header().Set("Date", "Tue, 29 Dec 2026 10:00:00 GMT")
				w.Header().Set("ETag", `"`+f.host+f.path+`"`)
				w.Write(wire)
				return
			}
		}
		http.NotFound(w, r)
	}), baseline)
	env.proxy.sessions = newSessionMap()
	if len(sc.personal) > 0 {
		personal := blocklist.NewRuleSet()
		for _, line := range sc.personal {
			personal.AddLine(line)
		}
		env.proxy.userRules.Store("cred-fixture", personal)
	}
	if sc.signedIn {
		env.proxy.sessions.Set("127.0.0.1", sessionEntry{Token: "fixture-token", CredentialID: "cred-fixture"})
	}
	const clientIP = "127.0.0.1"
	var rows []eligibilityRow
	for _, f := range fixtures {
		row := eligibilityRow{fixture: f.host + f.path, pre: preDecryptionCategory(env.proxy, clientIP, f.host), strictEligible: strictlyEligible(env.proxy, clientIP)}
		row.observed = obsNotFetched
		if row.pre != preBlocked && row.pre != prePassthrough {
			build := func() *http.Request {
				req := browserRequest(t, f.host, f.path)
				req.Host = f.host
				return req
			}
			direct, proxied := compareDirectAndProxied(t, env, tc, build)
			switch {
			case proxied.resp.StatusCode != direct.resp.StatusCode:
				row.observed = obsBlocked
			case len(headerDiff(direct.resp.Header, proxied.resp.Header)) == 0 && bytes.Equal(direct.body, proxied.body):
				row.observed = obsWire
			case bytes.Equal(decodeFixtureBody(t, direct.resp.Header.Get("Content-Encoding"), direct.body), decodeFixtureBody(t, proxied.resp.Header.Get("Content-Encoding"), proxied.body)):
				row.observed = obsContentOnly
			default:
				row.observed = obsModified
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// TestSelectiveInterceptionEligibility measures, per scenario, how often a
// decision made before decryption agrees with what inspection then did. It
// asserts the classification at the content level and that it is the same
// across the #43 matrix; wire-level counts are reported, not asserted, since
// they describe current re-encoding behaviour under review in #46.
func TestSelectiveInterceptionEligibility(t *testing.T) {
	want := map[string]map[string][2]string{
		"empty": {
			"news.test/": {preHostScoped, obsWire}, "blog.test/": {preHostScoped, obsWire}, "shop.test/": {preHostScoped, obsWire},
			"cdn.test/lib.js": {preHostScoped, obsWire}, "cdn.test/banner/ad.js": {preHostScoped, obsWire},
			"ads.tracker.test/ad.js": {preHostScoped, obsWire}, "metrics.test/p.gif": {preHostScoped, obsWire}, "bank.test/": {preHostScoped, obsWire},
		},
		"host-only": {
			"news.test/": {preHostScoped, obsModified}, "blog.test/": {preHostScoped, obsContentOnly}, "shop.test/": {preHostScoped, obsContentOnly},
			"cdn.test/lib.js": {preHostScoped, obsWire}, "cdn.test/banner/ad.js": {preHostScoped, obsWire},
			"ads.tracker.test/ad.js": {preBlocked, obsNotFetched}, "metrics.test/p.gif": {preBlocked, obsNotFetched}, "bank.test/": {preHostScoped, obsContentOnly},
		},
		"mixed": {
			"news.test/": {preInspect, obsModified}, "blog.test/": {preInspect, obsContentOnly}, "shop.test/": {preInspect, obsModified},
			"cdn.test/lib.js": {preInspect, obsWire}, "cdn.test/banner/ad.js": {preInspect, obsBlocked},
			"ads.tracker.test/ad.js": {preBlocked, obsNotFetched}, "metrics.test/p.gif": {preBlocked, obsNotFetched}, "bank.test/": {prePassthrough, obsNotFetched},
		},
		"personal/signed-in": {
			"news.test/": {preInspect, obsModified}, "blog.test/": {preInspect, obsContentOnly}, "shop.test/": {preInspect, obsModified},
			"cdn.test/lib.js": {preInspect, obsWire}, "cdn.test/banner/ad.js": {preInspect, obsBlocked},
			"ads.tracker.test/ad.js": {preBlocked, obsNotFetched}, "metrics.test/p.gif": {preBlocked, obsNotFetched}, "bank.test/": {prePassthrough, obsNotFetched},
		},
	}
	want["personal/guest"] = want["host-only"]

	for _, sc := range eligibilityScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			var reference []eligibilityRow
			for _, tc := range transparencyMatrix() {
				rows := measureEligibility(t, tc, sc)
				if reference == nil {
					reference = rows
				} else if !reflect.DeepEqual(rows, reference) {
					t.Errorf("%s classified differently:\n%v\nvs\n%v", tc.subtestN, rows, reference)
				}
			}
			counts := map[string]int{}
			strict := 0
			for _, row := range reference {
				counts[row.pre+" -> "+row.observed]++
				if row.strictEligible && row.pre != preBlocked && row.pre != prePassthrough {
					strict++
				}
				expected, ok := want[sc.name][row.fixture]
				if !ok {
					t.Errorf("no expectation for %s", row.fixture)
					continue
				}
				// Representation-only changes are compared at content level
				// so this measurement does not depend on #46's open fix.
				observed := row.observed
				if observed == obsWire && expected[1] == obsContentOnly {
					observed = obsContentOnly
				}
				if row.pre != expected[0] || observed != expected[1] {
					t.Errorf("%s: got %q / %q, want %q / %q", row.fixture, row.pre, row.observed, expected[0], expected[1])
				}
			}
			keys := make([]string, 0, len(counts))
			for k := range counts {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&b, "\n  %d  %s", counts[k], k)
			}
			t.Logf("%s: %d fixtures, %d strictly eligible (no rules of any kind)%s", sc.name, len(reference), strict, b.String())
		})
	}
}
