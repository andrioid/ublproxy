package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/html"

	"ublproxy/internal/blocklist"
)

// #46 streaming HTML. Three paths, each in every #43 mode/protocol
// combination with a local origin:
//   - no edit is possible for the page: stream at once, untouched
//   - an edit is certain early: commit edited headers and stream it
//   - an edit depends on content still to come: buffer, then send either
//     the edited page or the exact original
//
// A gated origin cannot send the tail until the client observes the first
// part. Timeouts guard deadlocks only; successful tests never wait for them.

const (
	streamGuard    = 5 * time.Second
	streamFirst    = `<!doctype html><html><head><title>stream</title>`
	streamFirstEnd = `<p>first</p>`
)

// holdTail must be called before starting the server. Defer the returned
// release in the test so a failed assertion cannot strand a handler on cleanup.
func (o *streamOrigin) holdTail() func() {
	release := make(chan struct{})
	o.release = release
	return sync.OnceFunc(func() { close(release) })
}

type streamOrigin struct {
	release  <-chan struct{}
	encoding string
	headers  http.Header
	first    string
	rest     string
	// abort ends the response with an error after the first part.
	abort bool
	// canceled is closed when the origin sees the request canceled.
	canceled chan struct{}
}

// streamWriter compresses with flushes so a decoder can see the first part
// before the origin finishes.
type streamWriter interface {
	io.Writer
	Flush() error
	Close() error
}

type identityStream struct{ io.Writer }

func (identityStream) Flush() error { return nil }
func (identityStream) Close() error { return nil }

func newStreamWriter(t *testing.T, encoding string, w io.Writer) streamWriter {
	t.Helper()
	switch encoding {
	case "gzip":
		gz, _ := gzip.NewWriterLevel(w, gzip.BestCompression)
		return gz
	case "br":
		return brotli.NewWriterLevel(w, brotli.BestCompression)
	case "zstd":
		zw, err := zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
		if err != nil {
			t.Fatal(err)
		}
		return zw
	}
	return identityStream{w}
}

func (o *streamOrigin) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range o.headers {
			w.Header()[k] = v
		}
		if o.encoding != "identity" {
			w.Header().Set("Content-Encoding", o.encoding)
		}
		sw := newStreamWriter(t, o.encoding, w)
		io.WriteString(sw, o.first)
		sw.Flush()
		w.(http.Flusher).Flush()
		if o.release != nil {
			select {
			case <-o.release:
			case <-r.Context().Done():
				if o.canceled != nil {
					close(o.canceled)
				}
				return
			}
		}
		if o.abort {
			panic(http.ErrAbortHandler)
		}
		io.WriteString(sw, o.rest)
		sw.Close()
	})
}

// bodyPump decodes a response body in the background so a test can wait for
// content to appear before the origin has finished.
type bodyPump struct {
	got  chan []byte
	done chan error
	buf  bytes.Buffer
}

func pumpBody(t *testing.T, resp *http.Response) *bodyPump {
	t.Helper()
	pump := &bodyPump{got: make(chan []byte, 64), done: make(chan error, 1)}
	go func() {
		var r io.Reader = resp.Body
		switch resp.Header.Get("Content-Encoding") {
		case "gzip":
			gz, err := gzip.NewReader(resp.Body)
			if err != nil {
				pump.done <- err
				return
			}
			r = gz
		case "br":
			r = brotli.NewReader(resp.Body)
		case "zstd":
			zr, err := zstd.NewReader(resp.Body)
			if err != nil {
				pump.done <- err
				return
			}
			defer zr.Close()
			r = zr
		}
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				pump.got <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				if err == io.EOF {
					err = nil
				}
				pump.done <- err
				return
			}
		}
	}()
	return pump
}

// waitFor reports whether want appeared in the decoded body within d.
func (p *bodyPump) waitFor(want string, d time.Duration) bool {
	deadline := time.After(d)
	for !strings.Contains(p.buf.String(), want) {
		select {
		case chunk := <-p.got:
			p.buf.Write(chunk)
		case <-deadline:
			return false
		}
	}
	return true
}

// errBodyTimeout is the test's own deadline, never the response's failure.
var errBodyTimeout = errors.New("body did not finish before the test deadline")

// finish returns the whole decoded body and the read error, if any.
func (p *bodyPump) finish(d time.Duration) (string, error) {
	deadline := time.After(d)
	for {
		select {
		case chunk := <-p.got:
			p.buf.Write(chunk)
		case err := <-p.done:
			for {
				select {
				case chunk := <-p.got:
					p.buf.Write(chunk)
				default:
					return p.buf.String(), err
				}
			}
		case <-deadline:
			return p.buf.String(), errBodyTimeout
		}
	}
}

type streamResult struct {
	resp *http.Response
	err  error
}

// openProxied sends req through the proxy and returns as soon as the
// response header arrives.
func openProxied(t *testing.T, env *interceptedEnv, tc transparencyCase, req *http.Request) <-chan streamResult {
	t.Helper()
	conn := dialProxyHost(t, env, req.URL.Hostname(), tc.downH2)
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	return openOn(t, conn, req)
}

func openOn(t *testing.T, conn *tls.Conn, req *http.Request) <-chan streamResult {
	t.Helper()
	ch := make(chan streamResult, 1)
	go func() { ch <- roundTripStreaming(t, conn, req) }()
	return ch
}

// roundTripStreaming is roundTrip without reading the body.
func roundTripStreaming(t *testing.T, conn *tls.Conn, req *http.Request) streamResult {
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		tr := &http.Transport{Protocols: protocols, DisableCompression: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
		t.Cleanup(tr.CloseIdleConnections)
		resp, err := tr.RoundTrip(req)
		return streamResult{resp, err}
	}
	if err := req.Write(conn); err != nil {
		return streamResult{nil, err}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	return streamResult{resp, err}
}

func waitHeader(t *testing.T, ch <-chan streamResult, d time.Duration) (*http.Response, bool) {
	t.Helper()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("request failed: %v", res.err)
		}
		return res.resp, true
	case <-time.After(d):
		return nil, false
	}
}

func streamRules(lines ...string) *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	for _, line := range lines {
		rs.AddLine(line)
	}
	if rs.ParseErrors() > 0 {
		panic(fmt.Sprintf("stream rules did not parse: %v", lines))
	}
	return rs
}

func htmlHeaders(extra ...string) http.Header {
	h := http.Header{"Content-Type": {"text/html; charset=utf-8"}, "Etag": {`"stream-v1"`}, "Last-Modified": {"Mon, 28 Dec 2026 10:00:00 GMT"}, "Vary": {"Origin"}, "Date": {"Tue, 29 Dec 2026 10:00:00 GMT"}}
	for i := 0; i+1 < len(extra); i += 2 {
		h.Add(extra[i], extra[i+1])
	}
	return h
}

// Path 1. The original streaming red test used lists whose simple selectors
// could still match later content, so under the #46 design that page is
// correctly buffered (see TestHTMLStreamUncertainLateMatch). Here no rule
// can edit the page at all, so it must stream at once and stay exact.
func TestHTMLStreamNoPossibleEdit(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		for _, encoding := range []string{"identity", "gzip"} {
			t.Run(tc.subtestN+"/"+encoding, func(t *testing.T) {
				t.Parallel()
				origin := &streamOrigin{encoding: encoding, headers: htmlHeaders(), first: streamFirst + "</head><body>" + streamFirstEnd, rest: "<p>rest</p></body></html>"}
				release := origin.holdTail()
				defer release()
				env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules("other.example##.ad"))
				resp, ok := waitHeader(t, openProxied(t, env, tc, browserRequest(t, "example.com", "/")), streamGuard)
				if !ok {
					t.Fatal("response header was held although no edit is possible")
				}
				pump := pumpBody(t, resp)
				if !pump.waitFor(streamFirstEnd, streamGuard) {
					t.Error("first part was held although no edit is possible")
				}
				release()
				body, err := pump.finish(4 * time.Second)
				if err != nil || body != origin.first+origin.rest {
					t.Errorf("body %q err %v", body, err)
				}
				if resp.Header.Get("Etag") != `"stream-v1"` || resp.Header.Get("Content-Encoding") != map[string]string{"identity": "", "gzip": "gzip"}[encoding] {
					t.Errorf("representation changed: %v", resp.Header)
				}
			})
		}
	}
}

// Path 2: an edit that is certain early streams the edited page as it
// arrives, with edited representation headers and CSP relaxed only for the
// kinds ublproxy may inject (SEC-07).
func TestHTMLStreamEarlyConfirmedEdit(t *testing.T) {
	const csp = "script-src 'self'; style-src 'self'"
	cases := []struct {
		name       string
		rules      []string
		first      string
		wantEarly  string // must arrive before the origin resumes
		wantNonces []string
		notNonce   []string
	}{
		// A scriptlet applies to every page on the site.
		{"scriptlet", []string{"example.com##+js(set, adsLoaded, true)"}, streamFirst + "</head><body>" + streamFirstEnd, "adsLoaded", []string{"script-src"}, []string{"style-src"}},
		// This class only appears after the initial HTML has been delivered.
		{"delayed site selector", []string{"example.com##.after-load"}, streamFirst + "</head><body>" + streamFirstEnd, ".after-load { display: none !important; }", []string{"style-src"}, []string{"script-src"}},
		// Attribute selectors cannot be pre-checked, so CSS is certain.
		{"unfiltered selector", []string{"example.com##div[data-ad]"}, streamFirst + "</head><body>" + streamFirstEnd, "div[data-ad] { display: none !important; }", []string{"style-src"}, []string{"script-src"}},
		// A blocked script tag in the first part is stripped there.
		{"stripped script", []string{"||ads.example.net^"}, streamFirst + `<script src="https://ads.example.net/a.js"></script></head><body>` + streamFirstEnd, "<!---->", nil, []string{"script-src", "style-src"}},
	}
	for _, tc := range transparencyMatrix() {
		for _, c := range cases {
			for _, encoding := range []string{"identity", "gzip", "br", "zstd"} {
				t.Run(tc.subtestN+"/"+c.name+"/"+encoding, func(t *testing.T) {
					t.Parallel()
					origin := &streamOrigin{encoding: encoding, headers: htmlHeaders("Content-Security-Policy", csp), first: c.first, rest: "<p>rest</p></body></html>"}
					release := origin.holdTail()
					defer release()
					env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules(c.rules...))
					resp, ok := waitHeader(t, openProxied(t, env, tc, browserRequest(t, "example.com", "/")), streamGuard)
					if !ok {
						t.Fatal("edited response header was held although the edit was certain")
					}
					pump := pumpBody(t, resp)
					if !pump.waitFor(streamFirstEnd, streamGuard) || !strings.Contains(pump.buf.String(), c.wantEarly) {
						t.Errorf("edited first part did not stream: %q", pump.buf.String())
					}
					release()
					body, err := pump.finish(4 * time.Second)
					if err != nil || !strings.HasSuffix(body, "<p>rest</p></body></html>") || !strings.Contains(body, c.wantEarly) {
						t.Errorf("body %q err %v", body, err)
					}
					if strings.Contains(body, "ads.example.net/a.js") {
						t.Error("blocked script tag survived")
					}
					for _, name := range []string{"Etag", "Last-Modified", "Content-Length"} {
						if v := resp.Header.Get(name); v != "" {
							t.Errorf("edited response kept %s %q", name, v)
						}
					}
					if resp.Header.Get("Content-Encoding") != "gzip" && resp.Header.Get("Content-Encoding") != encoding {
						t.Errorf("Content-Encoding %q", resp.Header.Get("Content-Encoding"))
					}
					policy := resp.Header.Get("Content-Security-Policy")
					for _, directive := range c.wantNonces {
						if !strings.Contains(policy, directive+" 'self' 'nonce-") {
							t.Errorf("%s lacks a nonce: %q", directive, policy)
						}
					}
					for _, directive := range c.notNonce {
						if strings.Contains(policy, directive+" 'self' 'nonce-") {
							t.Errorf("%s relaxed without injection: %q", directive, policy)
						}
					}
					if len(c.wantNonces) == 0 && policy != csp {
						t.Errorf("policy changed without injection: %q", policy)
					}
				})
			}
		}
	}
}

// The network matrix checks the resulting representation. Check the absence
// of an early commit separately, with an in-memory pipe: synctest.Wait returns
// when the filter is blocked reading the next chunk, independent of CPU speed.
func TestHTMLStreamNoCommitBeforeDecision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &proxyHandler{sessions: newSessionMap()}
		p.baselineRules.Store(streamRules("##.late-ad"))
		r, w := io.Pipe()
		defer w.Close()
		resp := &http.Response{StatusCode: 200, Header: htmlHeaders(), Body: r}
		plan := p.planHTML(resp, "example.com", "127.0.0.1")
		out := new(commitRecorder)
		done := make(chan error, 1)
		go func() {
			defer r.Close()
			_, _, err := p.filterHTML(plan, resp, out, false)
			done <- err
		}()
		if _, err := io.WriteString(w, streamFirst+"</head><body>"+streamFirstEnd); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if out.committed || out.Len() != 0 {
			t.Error("response sent before later content could decide it")
		}
		if _, err := io.WriteString(w, `<div class="late-ad"></div></body></html>`); err != nil {
			t.Fatal(err)
		}
		w.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !out.committed || !strings.Contains(out.String(), ".late-ad {") {
			t.Fatal("late edit not committed")
		}
	})
}

type commitRecorder struct {
	bufferOutput
	committed bool
}

func (o *commitRecorder) WriteHeader(*http.Response) { o.committed = true }

// Path 3: while only later content can decide whether the page is edited,
// nothing is sent. A late match yields the edited page with its CSS before
// </head>; no match yields the exact original representation.
func TestHTMLStreamUncertainLateMatch(t *testing.T) {
	const csp = "default-src 'self'"
	first := streamFirst + `<meta http-equiv="Content-Security-Policy" content="style-src 'self'"></head><body>` + streamFirstEnd
	for _, tc := range transparencyMatrix() {
		for _, late := range []bool{true, false} {
			for _, encoding := range []string{"gzip", "br", "zstd"} {
				name := fmt.Sprintf("%s/late_match=%t/%s", tc.subtestN, late, encoding)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					rest := `<div class="plain">x</div></body></html>`
					if late {
						rest = `<div class="late-ad">x</div></body></html>`
					}
					origin := &streamOrigin{encoding: encoding, headers: htmlHeaders("Content-Security-Policy", csp), first: first, rest: rest}
					env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules("##.late-ad", "||ads.example.net^"))
					ch := openProxied(t, env, tc, browserRequest(t, "example.com", "/"))

					resp, ok := waitHeader(t, ch, 4*time.Second)
					if !ok {
						t.Fatal("no response")
					}
					if !late {
						direct := roundTrip(t, dialDirect(t, env, tc.downH2), browserRequest(t, "example.com", "/"))
						wire, err := io.ReadAll(resp.Body)
						if err != nil || !bytes.Equal(wire, direct.body) {
							t.Errorf("original bytes not preserved (err %v)", err)
						}
						for _, d := range headerDiff(direct.resp.Header, resp.Header) {
							t.Errorf("header %s", d)
						}
						return
					}
					body, err := pumpBody(t, resp).finish(4 * time.Second)
					if err != nil {
						t.Fatal(err)
					}
					head, _, _ := strings.Cut(body, "</head>")
					if !strings.Contains(head, ".late-ad { display: none !important; }") || !strings.Contains(head, `<style nonce="`) {
						t.Errorf("late match not hidden from the head: %q", body)
					}
					if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "'nonce-") || !strings.Contains(body, `style-src &#39;self&#39; &#39;nonce-`) {
						t.Errorf("policies not relaxed for the injected style: %q / %q", resp.Header.Get("Content-Security-Policy"), body)
					}
					if resp.Header.Get("Etag") != "" || !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept-Encoding") {
						t.Errorf("edited representation headers: %v", resp.Header)
					}
				})
			}
		}
	}
}

// INT-02, INT-04, #46: a large page that no rule edits keeps its exact
// original representation, validators included, however much of it had to
// be held before that was known. It is larger than the size bound an
// earlier revision used to commit undecided pages to an edited form.
func TestHTMLStreamLargeNoMatch(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() < 3<<20; i++ {
		fmt.Fprintf(&b, `<p class="filler">paragraph %d</p>`, i)
	}
	filler := b.String()
	for _, tc := range transparencyMatrix() {
		for _, encoding := range []string{"identity", "gzip"} {
			t.Run(tc.subtestN+"/"+encoding, func(t *testing.T) {
				t.Parallel()
				origin := &streamOrigin{encoding: encoding, headers: htmlHeaders("Content-Security-Policy", "style-src 'self'"), first: streamFirst + "</head><body>" + filler, rest: `<div class="plain">x</div></body></html>`}
				env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules("##.late-ad", "||ads.example.net^"))
				direct := roundTripLarge(t, dialDirect(t, env, tc.downH2), browserRequest(t, "example.com", "/"))
				proxied := roundTripLarge(t, dialProxyHost(t, env, "example.com", tc.downH2), browserRequest(t, "example.com", "/"))
				if !bytes.Equal(direct.body, proxied.body) {
					t.Errorf("original bytes not preserved: direct %d bytes, proxied %d bytes", len(direct.body), len(proxied.body))
				}
				for _, d := range headerDiff(direct.resp.Header, proxied.resp.Header) {
					t.Errorf("header %s", d)
				}
			})
		}
	}
}

// roundTripLarge is roundTrip with a deadline that suits a multi-megabyte
// body under the race detector. The deadline only bounds failure.
func roundTripLarge(t *testing.T, conn *tls.Conn, req *http.Request) exchange {
	t.Helper()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	ex := roundTrip(t, conn, req)
	if ex.err != nil {
		t.Fatal(ex.err)
	}
	return ex
}

// After commit, later matches are still filtered: their CSS goes at the end
// of the body (#61), never into foreign (SVG) content, and blocked embeds
// are stripped.
func TestHTMLStreamEditsAfterCommit(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		t.Run(tc.subtestN, func(t *testing.T) {
			t.Parallel()
			origin := &streamOrigin{encoding: "identity", headers: htmlHeaders("Content-Security-Policy", "style-src 'self'"), first: streamFirst + "</head><body>" + streamFirstEnd,
				rest: `<svg><g class="svg-ad"></g></svg><div class="late-ad">x</div><iframe src="https://ads.example.net/f"></iframe></body></html>`}
			release := origin.holdTail()
			defer release()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules("example.com##+js(set, adsLoaded, true)", "##.late-ad", "##.svg-ad", "||ads.example.net^"))
			resp, ok := waitHeader(t, openProxied(t, env, tc, browserRequest(t, "example.com", "/")), streamGuard)
			if !ok {
				t.Fatal("no early response")
			}
			// Receiving headers alone does not mean the head has drained.
			pump := pumpBody(t, resp)
			if !pump.waitFor(streamFirstEnd, streamGuard) {
				t.Fatalf("first part held back: %q", pump.buf.String())
			}
			release()
			body, err := pump.finish(4 * time.Second)
			if err != nil {
				t.Fatal(err)
			}
			nonce := between(resp.Header.Get("Content-Security-Policy"), "'nonce-", "'")
			if nonce == "" {
				t.Fatalf("style-src not relaxed: %q", resp.Header.Get("Content-Security-Policy"))
			}
			for _, want := range []string{
				`<div class="late-ad">x</div><!----><style nonce="` + nonce + `">.svg-ad { display: none !important; }` + "\n" + `.late-ad { display: none !important; }` + "\n" + `</style></body></html>`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("missing %q in %q", want, body)
				}
			}
			if strings.Contains(body, "ads.example.net/f") || strings.Count(body, "<style") != 1 {
				t.Errorf("unexpected markup: %q", body)
			}
		})
	}
}

func between(s, start, end string) string {
	_, after, ok := strings.Cut(s, start)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(after, end)
	return v
}

// Errors are never turned into clean, truncated responses, and a client that
// goes away cancels the upstream request.
func TestHTMLStreamErrorsAndCancellation(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		for _, committed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/abort/committed=%t", tc.subtestN, committed), func(t *testing.T) {
				t.Parallel()
				rules := streamRules("##.late-ad")
				if committed {
					rules = streamRules("example.com##+js(set, adsLoaded, true)")
				}
				origin := &streamOrigin{encoding: "gzip", headers: htmlHeaders(), first: streamFirst + "</head><body>" + streamFirstEnd, abort: true}
				// For the committed case, abort only after the client sees the header.
				var release func()
				if committed {
					release = origin.holdTail()
					defer release()
				}
				env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), rules)
				ch := openProxied(t, env, tc, browserRequest(t, "example.com", "/"))
				select {
				case res := <-ch:
					if committed {
						release()
						if res.err != nil {
							t.Fatalf("expected a committed response before abort: %v", res.err)
						}
					}
					if res.err != nil {
						return // failing before the header is not a false success
					}
					// The abort must end the body promptly with a read error; the
					// test's own deadline expiring proves nothing.
					if _, err := pumpBody(t, res.resp).finish(4 * time.Second); err == nil {
						t.Error("aborted upstream became a complete response")
					} else if errors.Is(err, errBodyTimeout) {
						t.Errorf("body neither completed nor failed: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("no response")
				}
			})
		}
		t.Run(tc.subtestN+"/client_cancel", func(t *testing.T) {
			t.Parallel()
			origin := &streamOrigin{encoding: "gzip", headers: htmlHeaders(), first: streamFirst + "</head><body>" + streamFirstEnd, rest: "</body></html>", canceled: make(chan struct{})}
			release := origin.holdTail()
			defer release()
			env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules("example.com##+js(set, adsLoaded, true)"))
			conn := dialProxyHost(t, env, "example.com", tc.downH2)
			res := <-openOn(t, conn, browserRequest(t, "example.com", "/"))
			if res.err != nil {
				t.Fatal(res.err)
			}
			conn.Close()
			select {
			case <-origin.canceled:
			case <-time.After(streamGuard):
				t.Error("upstream request outlived the client")
			}
		})
	}
}

// filterPage runs one page through filterHTML on the buffered path, which
// shares every edit with streaming. It fails if the page was not edited.
// Extra parts force a new origin read, so tests can distinguish committed
// headers from a head that has already gone to the encoder.
func filterPage(t *testing.T, rules *blocklist.RuleSet, header http.Header, body string, rest ...string) (http.Header, string) {
	t.Helper()
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rules)
	resp := cspPage(header, body)
	if len(rest) > 0 {
		parts := []io.Reader{resp.Body}
		for _, part := range rest {
			parts = append(parts, strings.NewReader(part))
		}
		resp.Body = io.NopCloser(io.MultiReader(parts...))
	}
	out, _ := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if out == nil {
		t.Fatalf("page was not edited: %s", body)
	}
	return resp.Header, string(out)
}

var injectedNonceRe = regexp.MustCompile(`<(script|style) nonce="([^"]+)"`)

// injectedNonces returns the nonce of each tag ublproxy injected, by kind.
func injectedNonces(body string) map[string][]string {
	got := map[string][]string{}
	for _, m := range injectedNonceRe.FindAllStringSubmatch(body, -1) {
		got[m[1]] = append(got[m[1]], m[2])
	}
	return got
}

// SEC-07, #46 review: a <meta> policy that arrives after the edited page was
// committed (a scriptlet commits at once) must still allow what ublproxy
// injects after it, so every injection carries a nonce the policy names.
func TestHTMLStreamMetaPolicyAfterCommit(t *testing.T) {
	const page = `<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'"></head><body><div class="late"></div></body></html>`
	cases := []struct {
		name  string
		rules []string
		kinds []string
	}{
		{"scriptlet and late CSS", []string{"example.com##+js(set, adsLoaded, true)", "##.late"}, []string{"script", "style"}},
		{"CSS that needs no match", []string{"##div > .late"}, []string{"style"}},
		{"site CSS for a later insertion", []string{"example.com##.after-load"}, []string{"style"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, body := filterPage(t, streamRules(c.rules...), http.Header{}, page)
			meta := html.UnescapeString(between(body, `<meta http-equiv="Content-Security-Policy" content="`, `"`))
			nonces := injectedNonces(body)
			for _, kind := range c.kinds {
				if len(nonces[kind]) == 0 {
					t.Fatalf("injected %s has no nonce: %s", kind, body)
				}
				for _, n := range nonces[kind] {
					directive := regexp.MustCompile(kind + `-src [^;]*'nonce-` + regexp.QuoteMeta(n) + `'`)
					if !directive.MatchString(meta) {
						t.Errorf("meta policy %q does not allow injected %s nonce %q", meta, kind, n)
					}
				}
			}
			if strings.Contains(body, "<style>") || strings.Contains(body, "<script>(") {
				t.Errorf("an injection has no nonce: %s", body)
			}
		})
	}
}

// #46 review: <template> content is inert, so CSS placed inside it hides
// nothing. A match there still counts (script may clone it into the page),
// but its CSS goes at the end of the body (#61), and the head content is
// never placed inside a template either.
func TestHTMLStreamTemplateContent(t *testing.T) {
	cases := []struct {
		name, rules, body string
	}{
		{"match in template, then live", "##.late", `<script src="https://ads.example.net/a"></script><template><div class="late"></div></template><div class="late"></div>`},
		{"match only in template", "##.late", `<script src="https://ads.example.net/a"></script><template><div class="late"></div></template><p>x</p>`},
		{"nested template", "##.late", `<script src="https://ads.example.net/a"></script><template><template><div class="late"></div></template><p>t</p></template><p>x</p>`},
		{"body tag inside template", "example.com##+js(set, adsLoaded, true)", `<template><body></body></template><title>t</title>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			page := `<html><head>` + c.body + `</head><body></body></html>`
			if strings.Contains(c.body, "ads.example.net") {
				page = `<html><head></head><body>` + c.body + `</body></html>`
			}
			_, body := filterPage(t, streamRules("||ads.example.net^", c.rules), http.Header{"Content-Security-Policy": {"style-src 'self'"}}, page)
			depth, injected := 0, false
			z := html.NewTokenizer(strings.NewReader(body))
			for tt := z.Next(); tt != html.ErrorToken; tt = z.Next() {
				name, _ := z.TagName()
				switch {
				case tt == html.StartTagToken && string(name) == "template":
					depth++
				case tt == html.EndTagToken && string(name) == "template":
					depth--
				case tt == html.StartTagToken && (string(name) == "style" || string(name) == "script"):
					injected = true
					if depth > 0 {
						t.Errorf("<%s> injected inside a template: %s", name, body)
					}
				}
			}
			if !injected {
				t.Errorf("nothing injected: %s", body)
			}
			if strings.Contains(c.body, `class="late"></div></template>`) && !regexp.MustCompile(`<style nonce="[^"]+">[^<]*</style></body></html>$`).MatchString(body) {
				t.Errorf("CSS not placed at the end of the body: %s", body)
			}
		})
	}
}

// #46 review: stripping a blocked script is certain at its start tag, so the
// edited page commits then, without waiting for the closing tag.
func TestHTMLStreamCommitsAtBlockedStartTag(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &proxyHandler{sessions: newSessionMap()}
		p.baselineRules.Store(streamRules("||ads.example.net^"))
		r, w := io.Pipe()
		defer w.Close()
		resp := &http.Response{StatusCode: 200, Header: htmlHeaders(), Body: r}
		plan := p.planHTML(resp, "example.com", "127.0.0.1")
		out := new(commitRecorder)
		done := make(chan error, 1)
		go func() {
			defer r.Close()
			_, _, err := p.filterHTML(plan, resp, out, false)
			done <- err
		}()
		if _, err := io.WriteString(w, `<html><head><script src="https://ads.example.net/a">`); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !out.committed {
			t.Error("commit waited for the blocked script's closing tag")
		}
		io.WriteString(w, `var x = 1;</script></head><body>ok</body></html>`)
		w.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := out.String(); got != `<html><head><!----></head><body>ok</body></html>` {
			t.Errorf("body %q", got)
		}
	})
}

// SEC-07, #46 architect decision: a page already edited for another reason
// reserves a style nonce while CSS may still match, and only then. Pages
// left untouched keep their policies exactly.
func TestHTMLStreamStyleNonceScope(t *testing.T) {
	const csp = "script-src 'self'; style-src 'self'"
	t.Run("unused reserved nonce", func(t *testing.T) {
		h, body := filterPage(t, streamRules("||ads.example.net^", "##.late"), http.Header{"Content-Security-Policy": {csp}},
			`<html><head></head><body><script src="https://ads.example.net/a"></script><p>no match</p></body></html>`)
		got := h.Get("Content-Security-Policy")
		if strings.Contains(body, "<style") {
			t.Fatalf("CSS injected without a match: %s", body)
		}
		if !regexp.MustCompile(`^script-src 'self'; style-src 'self' 'nonce-[^']+'$`).MatchString(got) {
			t.Errorf("policy %q: want only style-src to gain a nonce", got)
		}
	})
	t.Run("late CSS uses the reserved nonce", func(t *testing.T) {
		h, body := filterPage(t, streamRules("||ads.example.net^", "##.late"), http.Header{"Content-Security-Policy": {csp}},
			`<html><head></head><body><script src="https://ads.example.net/a"></script><div class="late">x</div></body></html>`)
		nonces := injectedNonces(body)["style"]
		if len(nonces) != 1 || !strings.Contains(h.Get("Content-Security-Policy"), "style-src 'self' 'nonce-"+nonces[0]+"'") {
			t.Errorf("late style nonces %v not allowed by %q: %s", nonces, h.Get("Content-Security-Policy"), body)
		}
		if strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self' 'nonce-") {
			t.Errorf("script policy relaxed with no script injected: %q", h.Get("Content-Security-Policy"))
		}
	})
	t.Run("no CSS can match", func(t *testing.T) {
		h, _ := filterPage(t, streamRules("||ads.example.net^"), http.Header{"Content-Security-Policy": {csp}},
			`<html><head></head><body><script src="https://ads.example.net/a"></script></body></html>`)
		if got := h.Get("Content-Security-Policy"); got != csp {
			t.Errorf("policy changed although nothing needs a nonce: %q", got)
		}
	})
	t.Run("untouched page", func(t *testing.T) {
		p := &proxyHandler{sessions: newSessionMap()}
		p.baselineRules.Store(streamRules("||ads.example.net^", "##.late"))
		resp := cspPage(http.Header{"Content-Security-Policy": {csp}}, `<html><head></head><body><p>nothing</p></body></html>`)
		if out, _ := p.applyElementHiding(resp, "example.com", "127.0.0.1"); out != nil || resp.Header.Get("Content-Security-Policy") != csp {
			t.Errorf("untouched page changed: %q %s", resp.Header.Get("Content-Security-Policy"), out)
		}
	})
}

// discardOutput is a committed response whose client reads everything.
type discardOutput struct{}

func (discardOutput) Write(b []byte) (int, error) { return len(b), nil }
func (discardOutput) WriteHeader(*http.Response)  {}
func (discardOutput) Flush() error                { return nil }

// distinctTokenPage has n elements, each with its own class and id that no
// selector names, so none of them can ever match.
func distinctTokenPage(n int) []byte {
	var b strings.Builder
	b.WriteString(`<html><head></head><body>`)
	for i := range n {
		fmt.Fprintf(&b, `<DIV class="c%06d other-%06d" id="i%06d" data-x="%d">x</DIV>`, i, i, i, i)
	}
	b.WriteString(`<div class="ad">x</div></body></html>`)
	return []byte(b.String())
}

// #46 memory decision: on the committed path, per-tag work allocates nothing
// that grows with the number of tags, and class and id values no selector
// indexes are not remembered. Only buffer growth may scale (logarithmically).
func TestHTMLStreamTrackingAllocations(t *testing.T) {
	p := &proxyHandler{sessions: newSessionMap()}
	// The complex selector commits at once; .ad and #promo are indexed.
	p.baselineRules.Store(streamRules("##div > .never", "##.ad", "###promo", "##.a.b"))
	run := func(page []byte) float64 {
		return testing.AllocsPerRun(5, func() {
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(bytes.NewReader(page))}
			plan := p.planHTML(resp, "example.com", "127.0.0.1")
			handled, stats, err := p.filterHTML(plan, resp, discardOutput{}, false)
			if !handled || err != nil || stats.Hidden != 2 {
				t.Fatalf("handled %t, err %v, stats %+v", handled, err, stats)
			}
		})
	}
	small, large := run(distinctTokenPage(50)), run(distinctTokenPage(5000))
	if growth := large - small; growth > 100 {
		t.Errorf("allocations grew by %.0f for 4950 more tags (%.0f -> %.0f): per-tag or per-token state", growth, small, large)
	}
}

// Indexed-only tracking must keep the whole-page presence test exact,
// including compound selectors (#46).
func TestHTMLStreamCompoundSelectorPresence(t *testing.T) {
	rules := []string{"||ads.example.net^", "##.a.b", "##.c", "###x", "##.x", "##.d.d.e"}
	cases := []struct {
		name, body string
		hidden     []string
	}{
		{"one class of two", `<p class="a">`, nil},
		{"both on one element", `<p class="a b">`, []string{".a.b"}},
		{"both on different elements", `<p class="a"></p><p class="b">`, []string{".a.b"}},
		{"repeated class counts once", `<p class="a a"></p><p class=" a ">`, nil},
		{"repeated on other elements", `<p class="a"></p><p class="a"></p><p class="a">`, nil},
		{"duplicate class in selector", `<p class="d"></p><p class="e">`, []string{".d.d.e"}},
		{"id is not a class", `<p id="x">`, []string{"#x"}},
		{"class is not an id", `<p class="x">`, []string{".x"}},
		{"case sensitive", `<p class="A B C"></p><p id="X">`, nil},
		{"tab and newline separate", "<p class=\"a\tb\nc\">", []string{".a.b", ".c"}},
		{"padded id", `<p id="  x ">`, []string{"#x"}},
		{"first duplicate attribute wins", `<p class="c" class="a b">`, []string{".c"}},
		{"entity in value", `<p class="&#97; b">`, []string{".a.b"}},
		{"unrelated tokens", `<p class="ab ba" id="xx">`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The blocked script makes the page edited either way, so the CSS
			// shows exactly which selectors matched.
			_, body := filterPage(t, streamRules(rules...), http.Header{},
				`<html><head></head><body><script src="https://ads.example.net/a"></script>`+c.body+`</body></html>`)
			var got []string
			for _, sel := range []string{".a.b", ".c", "#x", ".x", ".d.d.e"} {
				if strings.Contains(body, sel+" {") || strings.Contains(body, sel+",") {
					got = append(got, sel)
				}
			}
			if strings.Join(got, " ") != strings.Join(c.hidden, " ") {
				t.Errorf("hidden %v, want %v: %s", got, c.hidden, body)
			}
		})
	}
}

// browserFixture is one filtered page for scripts/html-csp-browser.mjs,
// which loads it offline in Chromium and checks what actually applies.
type browserFixture struct {
	Name    string   `json:"name"`
	CSP     string   `json:"csp,omitempty"` // response header after filtering
	Body    string   `json:"body"`
	Hidden  []string `json:"hidden"`  // selectors that must not render
	Visible []string `json:"visible"` // selectors that must still render
	// AdsLoaded is whether the scriptlet must have run.
	AdsLoaded bool `json:"adsLoaded"`
	// SiteStyleBlocked: the site's own un-nonced inline style must stay
	// blocked, so the policy was not loosened beyond the nonce.
	SiteStyleBlocked bool `json:"siteStyleBlocked"`
}

// TestHTMLBrowserFixtures writes the CSP and <template> fixtures for the
// offline browser regression; it does nothing unless the script runs it.
func TestHTMLBrowserFixtures(t *testing.T) {
	path := os.Getenv("HTML_BROWSER_FIXTURES")
	if path == "" {
		t.Skip("run by scripts/html-csp-browser.mjs")
	}
	const scriptlet = "example.com##+js(set, adsLoaded, true)"
	const siteStyle = `<style>.site { visibility: hidden; }</style>`
	const meta = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'">`
	cases := []struct {
		browserFixture
		rules  []string
		header string
		page   string
	}{
		{browserFixture: browserFixture{Name: "meta policy after scriptlet commit", Hidden: []string{".late"}, Visible: []string{".site"}, AdsLoaded: true, SiteStyleBlocked: true},
			rules: []string{scriptlet, "##.late"},
			page:  `<html><head>` + meta + siteStyle + `</head><body><div class="late">ad</div><div class="site">site</div></body></html>`},
		{browserFixture: browserFixture{Name: "meta policy after CSS commit", Hidden: []string{".late"}, Visible: []string{".site"}, SiteStyleBlocked: true},
			rules: []string{"##div > .late"},
			page:  `<html><head>` + meta + siteStyle + `</head><body><div><p class="late">ad</p></div><div class="site">site</div></body></html>`},
		{browserFixture: browserFixture{Name: "template match then live match", Hidden: []string{"body > .late"}, Visible: []string{".site"}, SiteStyleBlocked: true},
			rules: []string{"||ads.example.net^", "##.late"}, header: "style-src 'self'",
			page: `<html><head>` + siteStyle + `</head><body><script src="https://ads.example.net/a"></script><template><div class="late">t</div></template><div class="late">ad</div><div class="site">site</div></body></html>`},
		{browserFixture: browserFixture{Name: "late CSS with reserved nonce", Hidden: []string{".late"}, Visible: []string{".site"}, SiteStyleBlocked: true},
			rules: []string{"||ads.example.net^", "##.late"}, header: "script-src 'self'; style-src 'self'",
			page: `<html><head>` + siteStyle + `</head><body><script src="https://ads.example.net/a"></script><p>first</p><div class="late">ad</div><div class="site">site</div></body></html>`},
		{browserFixture: browserFixture{Name: "unused reserved nonce", Visible: []string{".site"}, SiteStyleBlocked: true},
			rules: []string{"||ads.example.net^", "##.late"}, header: "script-src 'self'; style-src 'self'",
			page: `<html><head>` + siteStyle + `</head><body><script src="https://ads.example.net/a"></script><div class="site">site</div></body></html>`},
	}
	var fixtures []browserFixture
	for _, c := range cases {
		header := http.Header{}
		if c.header != "" {
			header.Set("Content-Security-Policy", c.header)
		}
		h, body := filterPage(t, streamRules(c.rules...), header, c.page)
		c.CSP, c.Body = h.Get("Content-Security-Policy"), body
		fixtures = append(fixtures, c.browserFixture)
	}
	data, err := json.MarshalIndent(fixtures, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// #46 memory decision: holding an undecided page costs its wire bytes plus
// its filtered output, and growing those holds must not copy them over and
// over. Not parallel: it reads process-wide allocation totals.
func TestHTMLStreamHeldBufferAllocations(t *testing.T) {
	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(streamRules("##.late-ad"))
	var b strings.Builder
	b.WriteString(`<html><head></head><body>`)
	for b.Len() < 4<<20 {
		b.WriteString(`<p>filler text that no selector matches, kept until the page ends</p>`)
	}
	b.WriteString(`<div class="late-ad">x</div></body></html>`)
	page := []byte(b.String())
	for _, late := range []bool{false, true} {
		body := page
		if !late {
			body = bytes.Replace(page, []byte("late-ad"), []byte("plain-x"), 1)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(bytes.NewReader(body))}
		plan := p.planHTML(resp, "example.com", "127.0.0.1")
		handled, _, err := p.filterHTML(plan, resp, discardOutput{}, false)
		if err != nil || handled != late {
			t.Fatalf("late=%t: handled %t, err %v", late, handled, err)
		}
		if !late {
			io.Copy(io.Discard, resp.Body)
		}
		runtime.ReadMemStats(&after)
		ratio := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
		// The hold itself is about 2x (wire plus output); 3x leaves room
		// for the tokenizer and small per-page state.
		if ratio > 3 {
			t.Errorf("late=%t: allocated %.1fx the page while holding it", late, ratio)
		}
	}
}

// #46 review: committed output handed to the encoder between upstream reads
// must still be flushed to the client before the next read waits, for any
// mix of tag sizes and at the exact drain boundary.
func TestHTMLStreamDrainedOutputIsFlushed(t *testing.T) {
	cases := map[string]string{
		"one token of exactly drainSize": `<div data-a="` + strings.Repeat("x", drainSize-len(`<div data-a="">`)) + `">`,
		"one token past drainSize":       `<div data-a="` + strings.Repeat("x", drainSize) + `">`,
		"short tags ending at drainSize": strings.Repeat("<p>x</p>", drainSize/8),
		"short tags past drainSize":      strings.Repeat("<p>x</p>", drainSize/8+1),
	}
	for name, first := range cases {
		for _, originGzip := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/origin_gzip=%t", name, originGzip), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					p := &proxyHandler{sessions: newSessionMap()}
					p.baselineRules.Store(streamRules("##div > .late"))
					r, w := io.Pipe()
					header := htmlHeaders()
					if originGzip {
						header.Set("Content-Encoding", "gzip")
					}
					req := browserRequest(t, "example.com", "/")
					req.Header.Set("Accept-Encoding", "gzip")
					resp := &http.Response{StatusCode: 200, Header: header, Body: r, Request: req}
					plan := p.planHTML(resp, "example.com", "127.0.0.1")
					out := new(commitRecorder)
					done := make(chan error, 1)
					go func() {
						defer r.Close()
						_, _, err := p.filterHTML(plan, resp, out, false)
						done <- err
					}()
					var origin io.Writer = w
					var zw *gzip.Writer
					if originGzip {
						zw = gzip.NewWriter(w)
						origin = zw
					}
					io.WriteString(origin, first)
					if zw != nil {
						zw.Flush()
					}
					synctest.Wait() // the filter now waits for the origin
					zr, err := gzip.NewReader(bytes.NewReader(out.Bytes()))
					if err != nil {
						t.Fatalf("no gzip output yet: %v", err)
					}
					got, _ := io.ReadAll(zr) // ends at the flushed data
					if !strings.Contains(string(got), first) {
						t.Errorf("client has %d decoded bytes; complete tokens withheld while the origin waits", len(got))
					}
					io.WriteString(origin, "</div>")
					if zw != nil {
						zw.Close()
					}
					w.Close()
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				})
			})
		}
	}
}
