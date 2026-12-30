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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
)

func interceptedDo(t *testing.T, conn *tls.Conn, h2 bool) func(*http.Request) (*http.Response, error) {
	t.Helper()
	if h2 {
		transport := interceptedHTTP2Transport(t, conn)
		return func(req *http.Request) (*http.Response, error) {
			// Pool by one URL origin while varying the actual :authority
			// through Host, so hostile authorities still use this connection.
			out := req.Clone(req.Context())
			out.URL.Host = "example.com"
			return transport.RoundTrip(out)
		}
	}
	reader := bufio.NewReader(conn)
	return func(req *http.Request) (*http.Response, error) {
		// Absolute-form requests also exercise attempts to replace the tunnel's
		// authority. The HTTP/2 transport sends the URL authority as :authority.
		if err := req.WriteProxy(conn); err != nil {
			return nil, err
		}
		return http.ReadResponse(reader, req)
	}
}

func interceptedProtocolMatrix(t *testing.T, check func(*testing.T, string, bool, bool)) {
	t.Helper()
	for _, mode := range []string{"connect", "transparent"} {
		for _, up := range []bool{false, true} {
			for _, down := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/upstream_h2=%t/downstream_h2=%t", mode, up, down), func(t *testing.T) { check(t, mode, up, down) })
			}
		}
	}
}

// FLT-01, INT-03: canonical HTTPS filtering URLs omit the default port,
// including when an absolute-form request or :authority names another host.
func TestInterceptedHTTP2CanonicalFilteringURL(t *testing.T) {
	interceptedProtocolMatrix(t, func(t *testing.T, mode string, up, down bool) {
		rules := blocklist.NewRuleSet()
		rules.AddLine("|https://example.com/ad.js|")
		var hits atomic.Int32
		env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); io.WriteString(w, "unblocked") }), rules)
		do := interceptedDo(t, env.dial(t, down), down)
		for _, authority := range []string{"example.com", "example.com:443", "other.invalid:8443"} {
			req, _ := http.NewRequest("GET", "https://"+authority+"/ad.js", nil)
			resp, err := do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 204 {
				t.Errorf("authority %s: anchored rule returned %d, want 204", authority, resp.StatusCode)
			}
		}
		if hits.Load() != 0 {
			t.Errorf("blocked requests reached upstream %d times", hits.Load())
		}
	})
}

// INT-03, SEC-01: filtering and upstream authority stay bound to the tunnel,
// while nondefault CONNECT ports remain part of the filtering URL and dial.
func TestInterceptedHTTP2PinnedRouting(t *testing.T) {
	interceptedProtocolMatrix(t, func(t *testing.T, mode string, up, down bool) {
		ports := []string{"443"}
		if mode == "connect" {
			ports = append(ports, "8443")
		}
		for _, port := range ports {
			t.Run(port, func(t *testing.T) {
				authority := "example.com"
				if port != "443" {
					authority = net.JoinHostPort(authority, port)
				}
				rules := blocklist.NewRuleSet()
				rules.AddLine("|https://" + authority + "/ad.js|")
				env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Host+" "+r.URL.RequestURI()) }), rules)
				dial := env.proxy.transport.DialContext
				destinations := make(chan string, 4)
				env.proxy.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					destinations <- addr
					return dial(ctx, network, addr)
				}
				do := interceptedDo(t, env.dialPort(t, down, port), down)
				req, _ := http.NewRequest("GET", "https://other.invalid:9443/allowed?q=1", nil)
				resp, err := do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if string(body) != authority+" /allowed?q=1" {
					t.Errorf("upstream authority/path = %q, want %q", body, authority+" /allowed?q=1")
				}
				select {
				case destination := <-destinations:
					if destination != net.JoinHostPort("example.com", port) {
						t.Errorf("dialed %s", destination)
					}
				case <-time.After(time.Second):
					t.Fatal("no upstream dial")
				}
				req, _ = http.NewRequest("GET", "https://other.invalid/ad.js", nil)
				resp, err = do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != 204 {
					t.Errorf("port %s anchored block = %d", port, resp.StatusCode)
				}
			})
		}
	})
}

// INT-02, INT-03: an upstream reset or truncated chunked response must not
// become a complete downstream message, even after a body prefix was delivered.
func TestInterceptedHTTP2AbortedResponse(t *testing.T) {
	interceptedProtocolMatrix(t, func(t *testing.T, mode string, up, down bool) {
		abort := make(chan struct{})
		var once sync.Once
		prefix := strings.Repeat("x", 8192)
		env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, prefix)
			w.(http.Flusher).Flush()
			select {
			case <-abort:
				panic(http.ErrAbortHandler)
			case <-r.Context().Done():
			}
		}), nil)
		t.Cleanup(func() { once.Do(func() { close(abort) }) })
		get := interceptedRequest(t, env.dial(t, down), down)
		resp, err := get("/abort")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body := make([]byte, 1024)
		if _, err := io.ReadFull(resp.Body, body); err != nil {
			t.Fatal(err)
		}
		if string(body) != prefix[:len(body)] {
			t.Fatal("body prefix changed")
		}
		once.Do(func() { close(abort) })
		tail, err := io.ReadAll(resp.Body)
		if err == nil {
			t.Errorf("aborted upstream became clean EOF after %d bytes", len(body)+len(tail))
		}
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Errorf("interruption was hidden until connection deadline: %v", err)
		}
	})
}

// BRW-03, INT-03: a small flushed SSE event must arrive while upstream remains
// open. The media type may have parameters; both hops can negotiate either HTTP.
func TestInterceptedHTTP2StreamingEvent(t *testing.T) {
	interceptedProtocolMatrix(t, func(t *testing.T, mode string, up, down bool) {
		env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			io.WriteString(w, "data: ready\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}), nil)
		conn := env.dial(t, down)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		get := interceptedRequest(t, conn, down)
		resp, err := get("/events")
		if err != nil {
			t.Fatalf("stream headers stalled: %v", err)
		}
		defer func() { conn.Close(); resp.Body.Close() }()
		first, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil || first != "data: ready\n" {
			t.Fatalf("first event stalled: %q, %v", first, err)
		}
	})
}

// INT-03: carrying an inbound Body through a new outbound request must retain
// known lengths, without manufacturing a length for an unbounded upload.
func TestInterceptedHTTP2UploadLength(t *testing.T) {
	interceptedProtocolMatrix(t, func(t *testing.T, mode string, up, down bool) {
		env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			fmt.Fprintf(w, "%d %v %s", r.ContentLength, r.TransferEncoding, body)
		}), nil)
		do := interceptedDo(t, env.dial(t, down), down)
		for _, known := range []bool{true, false} {
			req, _ := http.NewRequest("POST", "https://example.com/post", strings.NewReader("abc"))
			if !known {
				req.ContentLength = -1
				req.GetBody = nil
			}
			resp, err := do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := "3 [] abc"
			if !known {
				want = "-1 [] abc"
				if !up {
					want = "-1 [chunked] abc"
				}
			}
			if string(body) != want {
				t.Errorf("known length=%t: upstream got %q, want %q", known, body, want)
			}
		}
	})
}

// INT-03: buffering ordinary known-length downloads avoids explicit per-write
// flushes. Stream forwarding must not impose that cost on every response.
func TestInterceptedHTTP2OrdinaryDownloadBuffering(t *testing.T) {
	env := startInterceptedEnv(t, "connect", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "8192")
		io.WriteString(w, strings.Repeat("x", 8192))
	}), nil)
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "https://example.com/download", nil)
	env.proxy.ServeHTTP(recorder, req)
	if recorder.Code != 200 || recorder.Body.Len() != 8192 {
		t.Fatalf("download: %d / %d bytes", recorder.Code, recorder.Body.Len())
	}
	if recorder.Flushed {
		t.Error("ordinary known-length response was explicitly flushed")
	}
}

// INT-03: HTTP/2 wraps even a known-empty incoming body. Zero length must
// still be explicit upstream, while unknown uploads that end empty stay unknown.
func TestInterceptedHTTP2EmptyPOST(t *testing.T) {
	interceptedProtocolMatrix(t, func(t *testing.T, mode string, up, down bool) {
		env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			if r.URL.Path == "/empty" && r.ContentLength < 0 {
				w.WriteHeader(http.StatusLengthRequired)
			}
			fmt.Fprintf(w, "%d %v %d", r.ContentLength, r.TransferEncoding, len(body))
		}), nil)
		do := interceptedDo(t, env.dial(t, down), down)
		for _, known := range []bool{true, false} {
			req, _ := http.NewRequest("POST", "https://example.com/empty", http.NoBody)
			req.Header.Set("Content-Length", "0")
			if !known {
				req.URL.Path = "/unknown"
				req.Header.Del("Content-Length")
				req.Body = io.NopCloser(strings.NewReader(""))
				req.ContentLength = -1
				req.GetBody = nil
			}
			resp, err := do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := "0 [] 0"
			if !known {
				want = "-1 [] 0"
				if !up {
					want = "-1 [chunked] 0"
				}
			}
			if resp.StatusCode != http.StatusOK || string(body) != want {
				t.Errorf("known empty=%t: status=%d, upstream=%q, want 200 / %q", known, resp.StatusCode, body, want)
			}
		}
	})
}
