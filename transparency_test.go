package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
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
	// earlyVia is each informational response's Via value.
	earlyVia []string
	// declaredTrailers are the trailer names announced in the header.
	declaredTrailers []string
	err              error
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
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			mu.Lock()
			ex.early = append(ex.early, code)
			ex.earlyVia = append(ex.earlyVia, strings.Join(h.Values("Via"), ", "))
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
				ex.earlyVia = append(ex.earlyVia, strings.Join(ex.resp.Header.Values("Via"), ", "))
			}
		}
	}
	if ex.err != nil {
		return ex
	}
	for name := range ex.resp.Trailer {
		ex.declaredTrailers = append(ex.declaredTrailers, name)
	}
	sort.Strings(ex.declaredTrailers)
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

// headerDiff ignores Via: RFC 9110 section 7.6.3 requires this hop to add
// its own entry, which TestTransparencyRequestHeaders and
// TestTransparencyResponseHeaders check exactly.
func headerDiff(direct, proxied http.Header) []string {
	direct, proxied = direct.Clone(), proxied.Clone()
	direct.Del("Via")
	proxied.Del("Via")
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
		"other.test##.advert",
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

// INT-04, INT-02, SEC-07, SEC-09, #46: with lists loaded but no rule matching the
// page, the client receives the origin's exact representation: bytes,
// compression, validators, Vary and policies.
func TestTransparencyUnmodifiedHTMLMatchesDirect(t *testing.T) {
	page := unmatchedPage()
	for _, tc := range transparencyMatrix() {
		for _, encoding := range []string{"identity", "gzip", "br", "zstd"} {
			t.Run(tc.subtestN+"/"+encoding, func(t *testing.T) {
				t.Parallel()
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

// The first streaming regression here (red in b4c6397) loaded lists whose
// simple selectors could still match content the origin had not sent yet.
// The #46 design holds such a page until it is decided, so that case now
// lives in TestHTMLStreamUncertainLateMatch, and a page no rule can edit is
// checked for immediate streaming in TestHTMLStreamNoPossibleEdit.

// INT-04, RFC 9110 sections 7.6.1 and 10.1.4, SEC-09, #46: the origin sees the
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
				// An earlier intermediary's entry must survive (RFC 9110 7.6.3).
				req.Header.Set("Via", "1.0 corp-gateway")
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
			// RFC 9110 section 10.1.4: whoever sends TE also nominates it in
			// Connection. HTTP/2 has no Connection header (RFC 9113 8.2.2).
			if tc.upH2 {
				if v := proxied.Values("Connection"); len(v) != 0 {
					t.Errorf("Connection sent to an HTTP/2 origin: %q", v)
				}
			} else if !headerHasToken(proxied, "Connection", "te") {
				t.Errorf("TE not nominated in Connection: %q", proxied.Values("Connection"))
			}
			if !tc.downH2 && proxied.Get("X-Hop-Only") != "" {
				t.Errorf("Connection-nominated header forwarded upstream: %q", proxied.Get("X-Hop-Only"))
			}
			// The proxy appends one Via entry: the protocol it received from
			// the client and a generic pseudonym that names no product,
			// account or internal host (SEC-09).
			wantVia := "1.0 corp-gateway, 1.1 " + viaPseudonym
			if tc.downH2 {
				wantVia = "1.0 corp-gateway, 2 " + viaPseudonym
			}
			if got := strings.Join(proxied.Values("Via"), ", "); got != wantVia || direct.Get("Via") != "1.0 corp-gateway" {
				t.Errorf("Via: direct %q, proxied %q, want %q", direct.Get("Via"), got, wantVia)
			}
			assertGenericViaPseudonym(t)
			for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"} {
				if proxied.Get(name) != "" {
					t.Errorf("proxy added %s: %q", name, proxied.Get(name))
				}
			}
		})
	}
}

// INT-04, RFC 9110 sections 6.5 and 7.6.1, #46: responses keep their trailers, gain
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
				case "/via":
					h.Set("Content-Type", "text/plain")
					h.Set("Via", "1.1 origin-cache")
					io.WriteString(w, "ok")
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

			// The response entry names the protocol received from the origin.
			_, proxied = compareDirectAndProxied(t, env, tc, func() *http.Request {
				return browserRequest(t, "example.com", "/via")
			})
			wantVia := "1.1 origin-cache, 1.1 " + viaPseudonym
			if tc.upH2 {
				wantVia = "1.1 origin-cache, 2 " + viaPseudonym
			}
			if got := strings.Join(proxied.resp.Header.Values("Via"), ", "); got != wantVia {
				t.Errorf("response Via = %q, want %q", got, wantVia)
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

// INT-04, RFC 9110 section 15.2 and RFC 8297, #46: a proxy forwards 1xx responses it
// did not request, such as 103 Early Hints.
func TestTransparencyEarlyHints(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Link", "</style.css>; rel=preload; as=style")
				w.Header().Set("Via", "1.1 origin-cache")
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Del("Via")
				w.Header().Set("Content-Type", "text/plain")
				io.WriteString(w, "final")
			}), blocklist.NewRuleSet())
			direct, proxied := compareDirectAndProxied(t, env, tc, func() *http.Request {
				return browserRequest(t, "example.com", "/hints")
			})
			if !reflect.DeepEqual(direct.early, []int{103}) || !reflect.DeepEqual(proxied.early, direct.early) {
				t.Errorf("informational responses: direct %v, proxied %v", direct.early, proxied.early)
			}
			// Every forwarded message gets this hop's Via entry (RFC 9110
			// section 7.6.3), naming the protocol received from the origin.
			wantVia := "1.1 origin-cache, 1.1 " + viaPseudonym
			if tc.upH2 {
				wantVia = "1.1 origin-cache, 2 " + viaPseudonym
			}
			if !reflect.DeepEqual(proxied.earlyVia, []string{wantVia}) {
				t.Errorf("103 Via = %q, want %q", proxied.earlyVia, wantVia)
			}
		})
	}
}

// FLT-02, #46: a browser holding a validator for a page that was not
// filtered when cached must not be told to reuse it once a rule now applies.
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
	preSafe        = "safe: no rule can apply"
	preHeuristic   = "heuristic candidate: only host blocks (embeds unverified)"
	preInspect     = "needs inspection"

	obsNotFetched  = "not inspected"
	obsBlocked     = "blocked after inspection"
	obsWire        = "unchanged on the wire"
	obsContentOnly = "same content, representation changed"
	obsModified    = "content modified"
)

// classifyHost judges, from what the proxy knows before decryption, whether a
// host's traffic could be passed through without losing filtering. That
// knowledge is the device's address (so whether personal rules apply), the
// host from CONNECT or SNI, and the rules themselves. Blocks and explicit
// passthrough use the production decisions. Everything else is judged line
// by line, because modifier rules are outside RuleCount and lines added
// directly have no source catalogue entries.
//
// "Safe" means no loaded rule can act on the host. A "heuristic candidate"
// has only host blocks for other hosts: its own non-HTML responses are
// untouched, but its pages may embed a blocked host whose tags inspection
// would strip, so the candidate is a guess, not a guarantee.
func classifyHost(p *proxyHandler, sc eligibilityScenario, clientIP, host string) string {
	if _, blocked := p.hostBlockingDecision(clientIP, host); blocked {
		return preBlocked
	}
	if _, excepted := p.passthroughDecision(clientIP, host); excepted {
		return prePassthrough
	}
	lines := append([]string{}, sc.baseline...)
	if p.credentialForIP(clientIP) != "" {
		lines = append(lines, sc.personal...)
	}
	verdict := preSafe
	for _, line := range lines {
		affectsHost, hostBlock := lineEffect(line, host)
		if affectsHost {
			return preInspect
		}
		if hostBlock {
			verdict = preHeuristic
		}
	}
	return verdict
}

// lineEffect loads one rule line on its own and reports whether it can act
// on host's own traffic, or is a block for some whole host.
func lineEffect(line, host string) (affectsHost, hostBlock bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '!' || line[0] == '[' || (line[0] == '#' && !strings.HasPrefix(line, "##")) {
		return false, false
	}
	one := blocklist.NewRuleSet()
	one.AddLine(line)
	// AddLine sends a line to the host index and nowhere else, so a host
	// count of one means a plain host or hosts-file block.
	if one.HostCount() == 1 {
		return false, true
	}
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#?#") || strings.Contains(line, "#$#") {
		// Cosmetic lines act only where their domain scope applies.
		eh := one.ElementHidingForDomain(host)
		return (eh != nil && len(eh.Selectors) > 0) || len(one.ScriptletsForDomain(host)) > 0, false
	}
	// Any other network line, modifier or exception may match some URL on
	// any host: conservatively, it needs inspection everywhere.
	return true, false
}

type eligibilityFixture struct {
	host, target, contentType, encoding, body string
}

func eligibilityFixtures() []eligibilityFixture {
	return []eligibilityFixture{
		// The page's own host has no named rule, but it embeds a third-party
		// script from a host-blocked tracker.
		{"news.test", "/", "text/html", "identity", `<html><head></head><body><div class="promo">promo</div><p>news</p><script src="https://ads.tracker.test/ad.js"></script></body></html>`},
		{"blog.test", "/", "text/html", "gzip", `<html><head></head><body><p>blog</p></body></html>`},
		{"shop.test", "/", "text/html", "identity", `<html><head></head><body><div class="sponsored">sponsored</div><p>shop</p></body></html>`},
		// The origin echoes the request target, so $removeparam is observable.
		{"cdn.test", "/lib.js?utm_source=mail&v=2", "application/javascript", "identity", `console.log("lib")`},
		{"cdn.test", "/banner/ad.js", "application/javascript", "identity", `console.log("banner")`},
		{"ads.tracker.test", "/ad.js", "application/javascript", "identity", `console.log("ad")`},
		{"metrics.test", "/p.gif", "image/gif", "identity", "GIF89a"},
		{"bank.test", "/", "text/html", "identity", `<html><head></head><body>bank</body></html>`},
	}
}

type eligibilityScenario struct {
	name     string
	baseline []string
	personal []string // applied only to a signed-in device
	signedIn bool
}

func eligibilityScenarios() []eligibilityScenario {
	hostOnly := []string{"||ads.tracker.test^", "0.0.0.0 metrics.test"}
	personalRules := []string{"shop.test##.sponsored", "@@||bank.test^", "||cdn.test/banner/"}
	personalOnly := []string{"*$removeparam=utm_source", "shop.test##.sponsored"}
	return []eligibilityScenario{
		{name: "empty"},
		{name: "host-only", baseline: hostOnly},
		{name: "modifier-only", baseline: []string{"*$removeparam=utm_source", "||blog.test^$csp=script-src 'none'"}},
		{name: "cosmetic-only/one-site", baseline: []string{"shop.test##.sponsored"}},
		{name: "cosmetic-only/generic", baseline: []string{"##.promo"}},
		{name: "mixed", baseline: append(append([]string{}, hostOnly...), "/banner/*", "##.sponsored", "news.test##.promo", "@@||bank.test^")},
		{name: "personal/signed-in", baseline: hostOnly, personal: personalRules, signedIn: true},
		{name: "personal/guest", baseline: hostOnly, personal: personalRules},
		{name: "personal-only/signed-in", personal: personalOnly, signedIn: true},
		{name: "personal-only/guest", personal: personalOnly},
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
	fixture  string
	pre      string
	observed string
}

// representationHeaders describe how a body is encoded, not what it means.
var representationHeaders = map[string]bool{
	"Content-Encoding": true, "Content-Length": true, "Etag": true,
	"Last-Modified": true, "Accept-Ranges": true, "Vary": true,
}

func measureEligibility(t *testing.T, tc transparencyCase, sc eligibilityScenario) []eligibilityRow {
	t.Helper()
	fixtures := eligibilityFixtures()
	seeded := classificationProxy(sc)
	env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, f := range fixtures {
			if f.host == r.Host && strings.SplitN(f.target, "?", 2)[0] == r.URL.Path {
				wire := compressFixture(t, f.encoding, []byte(f.body))
				w.Header().Set("Content-Type", f.contentType)
				if f.encoding != "identity" {
					w.Header().Set("Content-Encoding", f.encoding)
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
				w.Header().Set("Date", "Tue, 29 Dec 2026 10:00:00 GMT")
				w.Header().Set("ETag", `"`+f.host+r.URL.Path+`"`)
				w.Header().Set("X-Fixture-Target", r.URL.RequestURI())
				w.Write(wire)
				return
			}
		}
		http.NotFound(w, r)
	}), seeded.getBaselineRules())
	env.proxy.sessions = seeded.sessions
	seeded.userRules.Range(func(k, v any) bool {
		env.proxy.userRules.Store(k, v)
		return true
	})
	const clientIP = "127.0.0.1"
	var rows []eligibilityRow
	for _, f := range fixtures {
		row := eligibilityRow{fixture: f.host + f.target, pre: classifyHost(env.proxy, sc, clientIP, f.host), observed: obsNotFetched}
		if row.pre != preBlocked && row.pre != prePassthrough {
			direct, proxied := compareDirectAndProxied(t, env, tc, func() *http.Request {
				return browserRequest(t, f.host, f.target)
			})
			semantic := false
			for _, d := range headerDiff(direct.resp.Header, proxied.resp.Header) {
				if !representationHeaders[strings.SplitN(d, ":", 2)[0]] {
					semantic = true
				}
			}
			switch {
			case proxied.resp.StatusCode != direct.resp.StatusCode:
				row.observed = obsBlocked
			case len(headerDiff(direct.resp.Header, proxied.resp.Header)) == 0 && bytes.Equal(direct.body, proxied.body):
				row.observed = obsWire
			case !semantic && bytes.Equal(decodeFixtureBody(t, direct.resp.Header.Get("Content-Encoding"), direct.body), decodeFixtureBody(t, proxied.resp.Header.Get("Content-Encoding"), proxied.body)):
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
// asserts outcomes at the content level and that they agree across the #43
// matrix. "Same content, representation changed" also accepts wire-identical
// responses, so preserving unchanged bytes does not alter the expectations.
func TestSelectiveInterceptionEligibility(t *testing.T) {
	const (
		news, blog, shop, lib, banner = "news.test/", "blog.test/", "shop.test/", "cdn.test/lib.js?utm_source=mail&v=2", "cdn.test/banner/ad.js"
		ad, pixel, bank               = "ads.tracker.test/ad.js", "metrics.test/p.gif", "bank.test/"
	)
	all := func(pre, obs string) map[string][2]string {
		m := map[string][2]string{}
		for _, f := range []string{news, blog, shop, lib, banner, ad, pixel, bank} {
			m[f] = [2]string{pre, obs}
		}
		return m
	}
	with := func(m map[string][2]string, overrides map[string][2]string) map[string][2]string {
		out := map[string][2]string{}
		for k, v := range m {
			out[k] = v
		}
		for k, v := range overrides {
			out[k] = v
		}
		return out
	}
	blocked := [2]string{preBlocked, obsNotFetched}
	hostOnly := with(all(preHeuristic, obsWire), map[string][2]string{
		// The heuristic misses: the page is edited because of what it embeds.
		news: {preHeuristic, obsModified},
		blog: {preHeuristic, obsContentOnly}, shop: {preHeuristic, obsContentOnly}, bank: {preHeuristic, obsContentOnly},
		ad: blocked, pixel: blocked,
	})
	inspectMixed := with(all(preInspect, obsWire), map[string][2]string{
		news: {preInspect, obsModified}, blog: {preInspect, obsContentOnly}, shop: {preInspect, obsModified},
		banner: {preInspect, obsBlocked}, ad: blocked, pixel: blocked, bank: {prePassthrough, obsNotFetched},
	})
	want := map[string]map[string][2]string{
		"empty":     all(preSafe, obsWire),
		"host-only": hostOnly,
		"modifier-only": with(all(preInspect, obsWire), map[string][2]string{
			lib: {preInspect, obsModified}, blog: {preInspect, obsModified},
		}),
		"cosmetic-only/one-site": with(all(preSafe, obsWire), map[string][2]string{
			shop: {preInspect, obsModified},
		}),
		"cosmetic-only/generic": with(all(preInspect, obsWire), map[string][2]string{
			news: {preInspect, obsModified}, blog: {preInspect, obsContentOnly}, shop: {preInspect, obsContentOnly}, bank: {preInspect, obsContentOnly},
		}),
		"mixed":              inspectMixed,
		"personal/signed-in": inspectMixed,
		"personal/guest":     hostOnly,
		"personal-only/signed-in": with(all(preInspect, obsWire), map[string][2]string{
			lib: {preInspect, obsModified}, shop: {preInspect, obsModified}, blog: {preInspect, obsContentOnly}, news: {preInspect, obsContentOnly}, bank: {preInspect, obsContentOnly},
		}),
		"personal-only/guest": all(preSafe, obsWire),
	}

	for _, sc := range eligibilityScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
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
			for _, row := range reference {
				counts[row.pre+" -> "+row.observed]++
				expected, ok := want[sc.name][row.fixture]
				if !ok {
					t.Errorf("no expectation for %s", row.fixture)
					continue
				}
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
			t.Logf("%s: %d fixtures%s", sc.name, len(reference), b.String())
		})
	}
}

// classificationProxy builds a handler with a scenario's rules, without any
// network listener, for checking pre-decryption classification alone.
func classificationProxy(sc eligibilityScenario) *proxyHandler {
	p := newProxyHandler(nil, nil)
	baseline := blocklist.NewRuleSet()
	for _, line := range sc.baseline {
		baseline.AddLine(line)
	}
	if baseline.ParseErrors() > 0 {
		panic(fmt.Sprintf("fixture baseline did not parse: %v", sc.baseline))
	}
	p.baselineRules.Store(baseline)
	p.sessions = newSessionMap()
	if len(sc.personal) > 0 {
		personal := blocklist.NewRuleSet()
		for _, line := range sc.personal {
			personal.AddLine(line)
		}
		if personal.ParseErrors() > 0 {
			panic(fmt.Sprintf("fixture personal rules did not parse: %v", sc.personal))
		}
		p.userRules.Store("cred-fixture", personal)
	}
	if sc.signedIn {
		p.sessions.Set("127.0.0.1", sessionEntry{Token: "fixture-token", CredentialID: "cred-fixture"})
	}
	return p
}

// Each set holds one kind of rule so a classifier that overlooks that kind
// is caught on its own. Modifier rules ($removeparam, $csp, $permissions,
// $header, $redirect-rule) live outside the URL rule count, and rules added
// line by line have no source catalogue entries.
func TestPreDecryptionClassificationIsolatedSets(t *testing.T) {
	for _, tc := range []struct {
		name string
		sc   eligibilityScenario
		host string
		want string
	}{
		{"empty", eligibilityScenario{}, "news.test", preSafe},
		{"modifier-only/removeparam", eligibilityScenario{baseline: []string{"*$removeparam=utm_source"}}, "news.test", preInspect},
		{"modifier-only/csp", eligibilityScenario{baseline: []string{"||news.test^$csp=script-src 'none'"}}, "news.test", preInspect},
		{"modifier-only/permissions", eligibilityScenario{baseline: []string{"||news.test^$permissions=geolocation=()"}}, "news.test", preInspect},
		{"modifier-only/header", eligibilityScenario{baseline: []string{"||news.test^$header=x-ad"}}, "news.test", preInspect},
		{"modifier-only/redirect-rule", eligibilityScenario{baseline: []string{"||news.test/ad.js$redirect-rule=noopjs"}}, "news.test", preInspect},
		{"cosmetic-only/generic", eligibilityScenario{baseline: []string{"##.sponsored"}}, "news.test", preInspect},
		{"cosmetic-only/generic-scriptlet", eligibilityScenario{baseline: []string{"##+js(set, adsLoaded, true)"}}, "news.test", preInspect},
		{"cosmetic-only/this-site", eligibilityScenario{baseline: []string{"news.test##.sponsored"}}, "news.test", preInspect},
		// A rule for another site cannot touch this host's responses.
		{"cosmetic-only/other-site", eligibilityScenario{baseline: []string{"shop.test##.sponsored"}}, "news.test", preSafe},
		{"personal-only/signed-in/removeparam", eligibilityScenario{personal: []string{"*$removeparam=utm_source"}, signedIn: true}, "news.test", preInspect},
		{"personal-only/signed-in/cosmetic", eligibilityScenario{personal: []string{"##.sponsored"}, signedIn: true}, "news.test", preInspect},
		{"personal-only/signed-in/host", eligibilityScenario{personal: []string{"||ads.tracker.test^"}, signedIn: true}, "news.test", preHeuristic},
		// Personal rules never apply to a guest device.
		{"personal-only/guest", eligibilityScenario{personal: []string{"*$removeparam=utm_source", "##.sponsored", "||ads.tracker.test^"}}, "news.test", preSafe},
		// Host blocks alone leave this host untouched only if none of its
		// pages embeds a blocked host: that cannot be known before decryption.
		{"host-only/other-host", eligibilityScenario{baseline: []string{"||ads.tracker.test^", "0.0.0.0 metrics.test"}}, "news.test", preHeuristic},
		{"host-only/blocked-host", eligibilityScenario{baseline: []string{"||ads.tracker.test^"}}, "ads.tracker.test", preBlocked},
		{"exception-only/passthrough", eligibilityScenario{baseline: []string{"@@||bank.test^"}}, "bank.test", prePassthrough},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := classificationProxy(tc.sc)
			if got := classifyHost(p, tc.sc, "127.0.0.1", tc.host); got != tc.want {
				t.Errorf("%s: got %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}

// assertGenericViaPseudonym keeps the Via entry free of anything that would
// identify ublproxy, its portal or the machine running it (SEC-09).
func assertGenericViaPseudonym(t *testing.T) {
	t.Helper()
	lower := strings.ToLower(viaPseudonym)
	for _, banned := range []string{"ublproxy", "ubl", "go-http", "golang", "portal", ".", ":"} {
		if strings.Contains(lower, banned) {
			t.Errorf("Via pseudonym %q contains %q", viaPseudonym, banned)
		}
	}
	if host, err := os.Hostname(); err == nil && host != "" && strings.Contains(lower, strings.ToLower(host)) {
		t.Errorf("Via pseudonym %q names this host", viaPseudonym)
	}
}

// #46 refetch policy (architect decision). The client's conditional request
// is forwarded as sent (RFC 9110 section 13.2.1). An eligible document GET
// that comes back 304 while filtering may apply is fetched once more without
// validators, and whatever that refetch returns goes to the client through
// normal handling: a body the client may already hold is still sent, because
// the proxy cannot tell whether that copy was filtered.
func TestTransparencyRevalidationRefetchGuards(t *testing.T) {
	type seenRequest struct{ method, inm, rng, ifMatch string }
	const page = `<html><head></head><body><div class="late">promo</div></body></html>`
	// fresh answers the unconditional refetch; nil serves page with ETag "v1".
	type freshFunc func(w http.ResponseWriter)
	status := func(code int) freshFunc {
		return func(w http.ResponseWriter) { w.WriteHeader(code) }
	}
	withETag := func(etag string) freshFunc {
		return func(w http.ResponseWriter) {
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, page)
		}
	}
	cases := []struct {
		name     string
		rules    []string
		edit     func(*http.Request)
		fresh    freshFunc
		want     int    // status the client gets
		wantETag string // ETag the client gets
		wantCSP  string // a policy the client must get
		wantCSS  string // selector the filter must inject, if any
		requests int    // requests the origin sees
	}{
		{name: "unchanged page, same validator", rules: []string{"##.never-present"}, want: 200, wantETag: `"v1"`, requests: 2},
		{name: "edited page", rules: []string{"example.com##.late"}, want: 200, wantCSS: ".late", requests: 2},
		{name: "site rule for delayed content", rules: []string{"example.com##.after-load"}, want: 200, wantCSS: ".after-load", requests: 2},
		{name: "changed validator", rules: []string{"##.never-present"}, fresh: withETag(`"v2"`), want: 200, wantETag: `"v2"`, requests: 2},
		{name: "weak validator", rules: []string{"##.never-present"}, fresh: withETag(`W/"v1"`), want: 200, wantETag: `W/"v1"`, requests: 2},
		{name: "missing validator", rules: []string{"##.never-present"}, fresh: withETag(""), want: 200, requests: 2},
		{name: "header modifier", rules: []string{"##.never-present", "||example.com^$csp=script-src 'none'"}, want: 200, wantCSP: "script-src 'none'", requests: 2},
		{name: "refetch answered 304", rules: []string{"example.com##.late"}, fresh: status(http.StatusNotModified), want: 304, wantETag: `"v1"`, requests: 2},
		{name: "refetch answered 503", rules: []string{"example.com##.late"}, fresh: status(http.StatusServiceUnavailable), want: 503, requests: 2},
		{name: "refetch answered 419", rules: []string{"example.com##.late"}, fresh: status(419), want: 419, requests: 2},
		{name: "policy modifier without HTML rules", rules: []string{"||example.com^$permissions=camera=()"}, want: 200, requests: 2},
		{name: "no rule can edit the page", rules: []string{"other.example##.late"}, want: 304, wantETag: `"v1"`, requests: 1},
		{name: "sub-resource", rules: []string{"example.com##.late"}, edit: func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "script") }, want: 304, wantETag: `"v1"`, requests: 1},
		{name: "range", rules: []string{"example.com##.late"}, edit: func(r *http.Request) { r.Header.Set("Range", "bytes=0-10") }, want: 304, wantETag: `"v1"`, requests: 1},
		{name: "if-match", rules: []string{"example.com##.late"}, edit: func(r *http.Request) { r.Header.Set("If-Match", `"v1"`) }, want: 304, wantETag: `"v1"`, requests: 1},
		{name: "unsafe method", rules: []string{"example.com##.late"}, edit: func(r *http.Request) {
			r.Method = http.MethodPost
			r.Body = io.NopCloser(strings.NewReader("x"))
			r.ContentLength = 1
		}, want: 304, wantETag: `"v1"`, requests: 1},
	}
	for _, tc := range transparencyMatrix() {
		for _, c := range cases {
			t.Run(tc.subtestN+"/"+c.name, func(t *testing.T) {
				t.Parallel()
				var mu sync.Mutex
				var seen []seenRequest
				env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					mu.Lock()
					seen = append(seen, seenRequest{r.Method, r.Header.Get("If-None-Match"), r.Header.Get("Range"), r.Header.Get("If-Match")})
					mu.Unlock()
					if r.Header.Get("If-None-Match") == `"v1"` {
						w.Header().Set("ETag", `"v1"`)
						w.WriteHeader(http.StatusNotModified)
						return
					}
					if c.fresh != nil {
						if c.want == http.StatusNotModified {
							w.Header().Set("ETag", `"v1"`)
						}
						c.fresh(w)
						return
					}
					withETag(`"v1"`)(w)
				}), streamRules(c.rules...))
				req := browserRequest(t, "example.com", "/")
				req.Header.Set("Accept-Encoding", "identity")
				req.Header.Set("If-None-Match", `"v1"`)
				if c.edit != nil {
					c.edit(req)
				}
				got := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
				if got.err != nil {
					t.Fatal(got.err)
				}
				mu.Lock()
				defer mu.Unlock()
				if got.resp.StatusCode != c.want || len(seen) != c.requests {
					t.Fatalf("client got %d, origin saw %v; want %d after %d requests", got.resp.StatusCode, seen, c.want, c.requests)
				}
				first := seen[0]
				if first.inm != `"v1"` || first.rng != req.Header.Get("Range") || first.ifMatch != req.Header.Get("If-Match") {
					t.Errorf("conditional request not forwarded as sent: %+v", first)
				}
				if len(seen) == 2 && (seen[1].inm != "" || seen[1].method != http.MethodGet) {
					t.Errorf("refetch kept validators or changed method: %+v", seen[1])
				}
				if c.wantETag != "" && got.resp.Header.Get("ETag") != c.wantETag {
					t.Errorf("ETag %q, want %q", got.resp.Header.Get("ETag"), c.wantETag)
				}
				if c.wantCSP != "" && !strings.Contains(strings.Join(got.resp.Header.Values("Content-Security-Policy"), ", "), c.wantCSP) {
					t.Errorf("header modifier lost: %v", got.resp.Header)
				}
				if c.wantCSP != "" && got.resp.Header.Get("ETag") != "" {
					t.Errorf("policy-modified response keeps its validator: %v", got.resp.Header)
				}
				if c.want == http.StatusOK {
					if c.wantCSS == "" {
						if string(got.body) != page {
							t.Errorf("unexpected HTML change: %q", got.body)
						}
					} else if !hidesSelector(string(got.body), c.wantCSS) || got.resp.Header.Get("ETag") != "" {
						t.Errorf("expected %s CSS and no origin validator: ETag %q, body %q", c.wantCSS, got.resp.Header.Get("ETag"), got.body)
					}
				}
			})
		}
	}
}

// #46 refetch policy: only a refetch that fails before any response arrives
// leaves the origin's 304 in place, with a warning that names no URL, query
// or client. A refetch whose body fails is not masked with that 304.
func TestTransparencyRevalidationRefetchFailures(t *testing.T) {
	var logs syncBuffer
	restore := replaceLogger(slog.NewTextHandler(&logs, nil))
	defer restore()
	for _, tc := range transparencyMatrix() {
		for _, failure := range []string{"before response", "during body"} {
			t.Run(tc.subtestN+"/"+failure, func(t *testing.T) {
				var mu sync.Mutex
				requests := 0
				env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					requests++
					mu.Unlock()
					if r.Header.Get("If-None-Match") == `"v1"` {
						// A new connection for the refetch: net/http retries
						// a request that failed on a reused one.
						w.Header().Set("Connection", "close")
						w.Header().Set("ETag", `"v1"`)
						w.WriteHeader(http.StatusNotModified)
						return
					}
					if failure == "during body" {
						w.Header().Set("Content-Type", "text/html")
						w.Header().Set("Content-Length", "1000")
						io.WriteString(w, `<html><head></head><body>`)
						w.(http.Flusher).Flush()
					}
					panic(http.ErrAbortHandler)
				}), streamRules("example.com##.late", "||example.com^$csp=script-src 'none'"))
				req := browserRequest(t, "example.com", "/private/page?token=secret-query")
				req.Header.Set("If-None-Match", `"v1"`)
				got := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
				mu.Lock()
				n := requests
				mu.Unlock()
				if n != 2 {
					t.Errorf("origin saw %d requests, want 2", n)
				}
				if failure == "during body" {
					// The abort must reach the client as an abort. The test's
					// own connection deadline expiring would prove nothing:
					// it is what a stalled response looks like.
					if got.err == nil || (got.resp != nil && got.resp.StatusCode == http.StatusNotModified) {
						t.Errorf("failed refetch body became a clean response: %v %v", got.resp, got.err)
					} else if isDeadlineError(got.err) {
						t.Errorf("response stalled until the test deadline instead of aborting: %v", got.err)
					}
					return
				}
				if got.err != nil || got.resp.StatusCode != http.StatusNotModified || got.resp.Header.Get("ETag") != `"v1"` {
					t.Fatalf("want the origin's 304 after a failed refetch, got %v %v", got.resp, got.err)
				}
				if v := got.resp.Header.Values("Content-Security-Policy"); len(v) != 0 {
					t.Errorf("304 fallback carries an added policy: %q", v)
				}
			})
		}
	}
	out := logs.String()
	if !strings.Contains(out, "http/refetch") || !strings.Contains(out, "level=WARN") {
		t.Errorf("no refetch warning logged:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "http/refetch") {
			continue
		}
		for _, private := range []string{"/private", "secret-query", "example.com", "127.0.0.1", "ip="} {
			if strings.Contains(line, private) {
				t.Errorf("refetch warning reveals %q: %s", private, line)
			}
		}
	}
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// INT-04, RFC 9110 section 6.5, #46 review: request trailers reach the origin.
func TestTransparencyRequestTrailers(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				w.Header().Set("X-Body", string(body))
				w.Header().Set("X-Trailer", r.Trailer.Get("X-End"))
			}), blocklist.NewRuleSet())
			direct, proxied := compareDirectAndProxied(t, env, tc, func() *http.Request {
				req := browserRequest(t, "example.com", "/upload")
				req.Method = http.MethodPost
				req.Header.Set("Sec-Fetch-Dest", "empty")
				req.Body = io.NopCloser(strings.NewReader("chunk"))
				req.ContentLength = -1
				req.Trailer = http.Header{"X-End": {"done"}}
				return req
			})
			for name, ex := range map[string]exchange{"direct": direct, "proxied": proxied} {
				if ex.resp.Header.Get("X-Body") != "chunk" || ex.resp.Header.Get("X-Trailer") != "done" {
					t.Errorf("%s: origin saw body %q, trailer %q", name, ex.resp.Header.Get("X-Body"), ex.resp.Header.Get("X-Trailer"))
				}
			}
		})
	}
}

// #46 review: once a page is edited, trailers that describe the original
// representation (digests) would be wrong. Other trailers are forwarded.
func TestTransparencyEditedPageTrailers(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Trailer", "Content-Digest, Repr-Digest, X-Checksum")
				io.WriteString(w, `<html><head></head><body><div class="late">x</div>`)
				w.(http.Flusher).Flush()
				io.WriteString(w, `</body></html>`)
				w.Header().Set("Content-Digest", "sha-256=:b3JpZ2luYWw=:")
				w.Header().Set("Repr-Digest", "sha-256=:b3JpZ2luYWw=:")
				w.Header().Set("X-Checksum", "kept")
			}), streamRules("##.late"))
			req := browserRequest(t, "example.com", "/")
			req.Header.Set("TE", "trailers")
			got := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
			if got.err != nil {
				t.Fatal(got.err)
			}
			if !strings.Contains(string(decodeFixtureBody(t, got.resp.Header.Get("Content-Encoding"), got.body)), ".late {") {
				t.Fatal("fixture page was not edited")
			}
			for _, name := range []string{"Content-Digest", "Repr-Digest"} {
				if v := got.resp.Trailer.Get(name); v != "" {
					t.Errorf("stale %s trailer on the edited page: %q", name, v)
				}
				if headerHasToken(got.resp.Header, "Trailer", name) {
					t.Errorf("edited page announces %s", name)
				}
			}
			if got.resp.Trailer.Get("X-Checksum") != "kept" {
				t.Errorf("other trailer lost: %v", got.resp.Trailer)
			}
		})
	}
}

// syncBuffer collects log output written from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// isDeadlineError reports a test's own connection deadline or timeout.
func isDeadlineError(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// INT-04, #46 review: HTTP/2 can carry trailers after a body of known
// length; HTTP/1.1 only after a chunked one. Crossing protocols must keep the
// trailers, and an ordinary known length without trailers stays a known
// length.
func TestTransparencyKnownLengthTrailers(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				w.Header().Set("X-Body", string(body))
				w.Header().Set("X-Request-Length", strconv.FormatInt(r.ContentLength, 10))
				w.Header().Set("X-Request-Trailer", r.Trailer.Get("X-End"))
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", "5")
				if r.URL.Path == "/trailer" {
					w.Header().Set("Trailer", "X-Sum")
				}
				io.WriteString(w, "hello")
				if r.URL.Path == "/trailer" {
					w.Header().Set("X-Sum", "abc")
				}
			}), blocklist.NewRuleSet())
			for _, withTrailer := range []bool{true, false} {
				path := "/plain"
				if withTrailer {
					path = "/trailer"
				}
				req := browserRequest(t, "example.com", path)
				req.Method = http.MethodPost
				req.Header.Set("Sec-Fetch-Dest", "empty")
				req.Header.Set("TE", "trailers")
				req.Body = io.NopCloser(strings.NewReader("chunk"))
				req.ContentLength = 5
				if withTrailer && tc.downH2 {
					// Only HTTP/2 can send a request trailer with a known length.
					req.Trailer = http.Header{"X-End": {"done"}}
				}
				got := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
				if got.err != nil {
					t.Fatal(got.err)
				}
				h := got.resp.Header
				if h.Get("X-Body") != "chunk" || string(got.body) != "hello" {
					t.Fatalf("%s: bodies %q / %q", path, h.Get("X-Body"), got.body)
				}
				if req.Trailer != nil && h.Get("X-Request-Trailer") != "done" {
					t.Errorf("%s: request trailer lost (origin saw length %s)", path, h.Get("X-Request-Length"))
				}
				if withTrailer {
					// An HTTP/1.1 origin cannot send trailers after a known
					// length at all, so only HTTP/2 origins send them here.
					if tc.upH2 && got.resp.Trailer.Get("X-Sum") != "abc" {
						t.Errorf("%s: response trailer lost: header %v, trailer %v", path, h, got.resp.Trailer)
					}
					continue
				}
				// No trailers: known lengths stay known in both directions.
				if h.Get("X-Request-Length") != "5" || got.resp.ContentLength != 5 {
					t.Errorf("%s: known length lost: origin saw %s, client got %d", path, h.Get("X-Request-Length"), got.resp.ContentLength)
				}
			}
		})
	}
}

// #46 policy-safe revalidation (architect decision). A 304 updates the
// header the browser stored (RFC 9111 section 4.3.4), so policies ublproxy
// adds with $csp or $permissions must never ride on one: they would replace
// the site's own. Instead a matching modifier makes an eligible document
// revalidation fetch the full page once, and a response that carries an
// added policy loses its validators, so the browser cannot later revalidate
// that modified copy back into use after the rule changes or goes away.
func TestTransparencyRevalidationPolicyModifiers(t *testing.T) {
	const sitePolicy = "default-src 'self'"
	const sitePermissions = "geolocation=()"
	type seen struct{ inm string }
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var requests []seen
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests = append(requests, seen{r.Header.Get("If-None-Match")})
				mu.Unlock()
				h := w.Header()
				h.Set("ETag", `"v1"`)
				h.Set("Last-Modified", "Mon, 28 Dec 2026 10:00:00 GMT")
				h.Set("Content-Security-Policy", sitePolicy)
				h.Set("Permissions-Policy", sitePermissions)
				h.Set("Cache-Control", "no-cache")
				if r.Header.Get("If-None-Match") == `"v1"` {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				h.Set("Content-Type", "text/html")
				io.WriteString(w, `<html><head></head><body>page</body></html>`)
			}), blocklist.NewRuleSet())
			take := func() []seen {
				mu.Lock()
				defer mu.Unlock()
				got := requests
				requests = nil
				return got
			}
			get := func(t *testing.T, conditional bool, edit func(*http.Request)) exchange {
				t.Helper()
				req := browserRequest(t, "example.com", "/")
				if conditional {
					req.Header.Set("If-None-Match", `"v1"`)
				}
				if edit != nil {
					edit(req)
				}
				got := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
				if got.err != nil {
					t.Fatal(got.err)
				}
				return got
			}
			// policies checks the site's values are kept and only want is added.
			policies := func(t *testing.T, got exchange, wantCSP, wantPerm []string) {
				t.Helper()
				if v := got.resp.Header.Values("Content-Security-Policy"); !reflect.DeepEqual(v, wantCSP) {
					t.Errorf("CSP %q, want %q", v, wantCSP)
				}
				if v := got.resp.Header.Values("Permissions-Policy"); !reflect.DeepEqual(v, wantPerm) {
					t.Errorf("Permissions-Policy %q, want %q", v, wantPerm)
				}
			}
			noValidators := func(t *testing.T, got exchange) {
				t.Helper()
				if got.resp.Header.Get("ETag") != "" || got.resp.Header.Get("Last-Modified") != "" {
					t.Errorf("policy-modified response keeps validators: %v", got.resp.Header)
				}
			}
			rules := func(lines ...string) { env.proxy.baselineRules.Store(streamRules(lines...)) }

			t.Run("no rule: conditional forwarded, 304 untouched", func(t *testing.T) {
				got := get(t, true, nil)
				if got.resp.StatusCode != http.StatusNotModified || !reflect.DeepEqual(take(), []seen{{`"v1"`}}) {
					t.Fatalf("got %d", got.resp.StatusCode)
				}
				policies(t, got, []string{sitePolicy}, []string{sitePermissions})
			})
			t.Run("add: revalidation fetches the full page", func(t *testing.T) {
				rules("||example.com^$csp=script-src 'none'")
				got := get(t, true, nil)
				if got.resp.StatusCode != http.StatusOK || !reflect.DeepEqual(take(), []seen{{`"v1"`}, {""}}) {
					t.Fatalf("got %d; want the refetched page", got.resp.StatusCode)
				}
				policies(t, got, []string{sitePolicy, "script-src 'none'"}, []string{sitePermissions})
				noValidators(t, got)
			})
			t.Run("change: a full fetch gets the new policy", func(t *testing.T) {
				rules("||example.com^$permissions=camera=()")
				got := get(t, false, nil)
				take()
				policies(t, got, []string{sitePolicy}, []string{sitePermissions, "camera=()"})
				noValidators(t, got)
			})
			t.Run("a permissions rule cannot reopen a denied feature", func(t *testing.T) {
				rules("||example.com^$permissions=geolocation=(self)")
				got := get(t, true, nil)
				if got.resp.StatusCode != http.StatusOK || !reflect.DeepEqual(take(), []seen{{`"v1"`}, {""}}) {
					t.Fatal("expected a full response on revalidation")
				}
				policies(t, got, []string{sitePolicy}, []string{sitePermissions})
				if got.resp.Header.Get("ETag") != `"v1"` || got.resp.Header.Get("Last-Modified") == "" {
					t.Error("skipping a conflicting rule removed validators")
				}
			})
			t.Run("personal rules cannot reopen network or site denials", func(t *testing.T) {
				rules("||example.com^$permissions=camera=()")
				p := env.proxy
				p.sessions = newSessionMap()
				p.sessions.Set("127.0.0.1", sessionEntry{CredentialID: "reader"})
				p.userRules.Store("reader", decisionRules("||example.com^$permissions=camera=(self)|geolocation=*|microphone=()"))
				t.Cleanup(func() { p.sessions.Delete("127.0.0.1") })
				got := get(t, false, nil)
				take()
				policies(t, got, []string{sitePolicy}, []string{sitePermissions, "camera=()", "microphone=()"})
				noValidators(t, got)
			})
			t.Run("remove: the original page and validators return", func(t *testing.T) {
				rules()
				got := get(t, false, nil)
				take()
				policies(t, got, []string{sitePolicy}, []string{sitePermissions})
				if got.resp.Header.Get("ETag") != `"v1"` {
					t.Errorf("validator not restored: %v", got.resp.Header)
				}
			})
			t.Run("304 that cannot be refetched gets no added policy", func(t *testing.T) {
				rules("||example.com^$csp=script-src 'none'", "||example.com^$permissions=camera=()")
				got := get(t, true, func(r *http.Request) { r.Header.Set("Range", "bytes=0-5") })
				if got.resp.StatusCode != http.StatusNotModified || len(take()) != 1 {
					t.Fatalf("got %d", got.resp.StatusCode)
				}
				policies(t, got, []string{sitePolicy}, []string{sitePermissions})
			})
		})
	}
}

// #46 review: a response that cannot have a body (RFC 9110 sections 6.4.1,
// 15.3.5 and 15.4.5) is not an HTML page, whatever its Content-Type says.
// A rule whose edit is certain at the start of a page must not give it a
// body, a nonce in its policy or new representation metadata; a 304 in
// particular updates the browser's stored header (RFC 9111 section 4.3.4).
// The 304s cover an ineligible conditional request and the fallback after a
// refetch fails; 204, 205 and HEAD are the other bodyless responses an
// origin may label text/html.
func TestTransparencyBodylessHTMLResponses(t *testing.T) {
	const sitePolicy = "default-src 'self'"
	cases := []struct {
		name, method, path string
		conditional, rng   bool
		status             int
	}{
		{"ineligible 304", http.MethodGet, "/304", true, true, http.StatusNotModified},
		{"304 after failed refetch", http.MethodGet, "/304", true, false, http.StatusNotModified},
		{"204", http.MethodGet, "/204", false, false, http.StatusNoContent},
		{"205", http.MethodGet, "/205", false, false, http.StatusResetContent},
		{"HEAD", http.MethodHead, "/page", false, false, http.StatusOK},
	}
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := w.Header()
				h.Set("Date", "Wed, 30 Dec 2026 10:00:00 GMT")
				h.Set("Content-Type", "text/html; charset=utf-8")
				h.Set("ETag", `"v1"`)
				h.Set("Last-Modified", "Mon, 28 Dec 2026 10:00:00 GMT")
				h.Set("Content-Security-Policy", sitePolicy)
				h.Set("Cache-Control", "no-cache")
				switch r.URL.Path {
				case "/304":
					if r.Header.Get("If-None-Match") != `"v1"` {
						// The refetch fails before any response.
						panic(http.ErrAbortHandler)
					}
					h.Set("Connection", "close")
					w.WriteHeader(http.StatusNotModified)
				case "/204":
					w.WriteHeader(http.StatusNoContent)
				case "/205":
					w.WriteHeader(http.StatusResetContent)
				default:
					h.Set("Content-Length", "44")
					io.WriteString(w, `<html><head></head><body>page</body></html>`)
				}
			}), streamRules(`##div[id^="gpt-slot"]`))
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					build := func() *http.Request {
						req := browserRequest(t, "example.com", c.path)
						req.Method = c.method
						if c.conditional {
							req.Header.Set("If-None-Match", `"v1"`)
						}
						if c.rng {
							req.Header.Set("Range", "bytes=0-5")
						}
						return req
					}
					direct, proxied := compareDirectAndProxied(t, env, tc, build)
					if proxied.resp.StatusCode != c.status || direct.resp.StatusCode != c.status {
						t.Fatalf("status direct %d, proxied %d, want %d", direct.resp.StatusCode, proxied.resp.StatusCode, c.status)
					}
					if len(proxied.body) != 0 {
						t.Errorf("bodyless response got a body: %q", proxied.body)
					}
					if diffs := headerDiff(direct.resp.Header, proxied.resp.Header); len(diffs) > 0 {
						t.Errorf("header changed:\n%s", strings.Join(diffs, "\n"))
					}
				})
			}
		})
	}
}

// #46 review: a response that gets an added $csp or $permissions policy
// loses its validators (see TestTransparencyRevalidationPolicyModifiers),
// and that includes validators the origin sends as trailers. They must
// leave the Trailer declaration before the header is forwarded and be
// dropped again after the body, when trailer values arrive, including
// ones the origin did not declare. Other trailers and unmodified responses
// are forwarded as before.
func TestTransparencyPolicyModifiedTrailers(t *testing.T) {
	rules := map[string][]string{
		"none":        nil,
		"csp":         {"||example.com^$csp=script-src 'none'"},
		"permissions": {"||example.com^$permissions=camera=()"},
	}
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := w.Header()
				h.Set("Content-Type", r.URL.Query().Get("type"))
				h.Set("Trailer", "ETag, X-Sum")
				io.WriteString(w, `<html><head></head><body>page</body></html>`)
				w.(http.Flusher).Flush()
				h.Set("ETag", `"v1"`)
				h.Set("X-Sum", "abc")
				// Undeclared; only HTTP/2 can carry it.
				h.Set(http.TrailerPrefix+"Last-Modified", "Mon, 28 Dec 2026 10:00:00 GMT")
			}), blocklist.NewRuleSet())
			for _, name := range []string{"none", "csp", "permissions"} {
				for _, mediaType := range []string{"text/html", "application/json"} {
					t.Run(name+"/"+mediaType, func(t *testing.T) {
						env.proxy.baselineRules.Store(streamRules(rules[name]...))
						req := browserRequest(t, "example.com", "/?type="+url.QueryEscape(mediaType))
						req.Header.Set("TE", "trailers")
						got := roundTrip(t, dialProxyHost(t, env, "example.com", tc.downH2), req)
						if got.err != nil {
							t.Fatal(got.err)
						}
						declared := strings.Join(got.declaredTrailers, ",")
						tr := got.resp.Trailer
						if tr.Get("X-Sum") != "abc" {
							t.Errorf("unrelated trailer lost: %v", tr)
						}
						if name == "none" {
							if tr.Get("ETag") != `"v1"` || !strings.Contains(strings.ToLower(declared), "etag") {
								t.Errorf("unmodified response lost its ETag trailer: declared %q, trailer %v", declared, tr)
							}
							return
						}
						if strings.Contains(strings.ToLower(declared), "etag") || strings.Contains(strings.ToLower(declared), "last-modified") {
							t.Errorf("policy-modified response declares validator trailers: %q", declared)
						}
						if tr.Get("ETag") != "" || tr.Get("Last-Modified") != "" {
							t.Errorf("policy-modified response carries validator trailers: %v", tr)
						}
					})
				}
			}
		})
	}
}
