package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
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
	"ublproxy/internal/ca"
)

// Exercise the real CONNECT and transparent listener paths. Only routing and
// trust roots are replaced; protocol negotiation uses the production defaults.
type interceptedEnv struct {
	proxy    *proxyHandler
	upstream *httptest.Server
	address  string
	mode     string
	roots    *x509.CertPool
	cancel   context.CancelFunc
	done     <-chan struct{}
}

// Generating a CA for every protocol combination dominates fixture setup.
// Share only the read-only signer and certificate within this test process.
var interceptionTestCA = sync.OnceValues(func() (*x509.Certificate, *rsa.PrivateKey) {
	cert, key, err := ca.Generate()
	if err != nil {
		panic(fmt.Errorf("generate interception test CA: %w", err))
	}
	return cert, key
})

func startInterceptedEnv(t *testing.T, mode string, upstreamH2 bool, handler http.Handler, rules *blocklist.RuleSet) *interceptedEnv {
	t.Helper()
	upstream := httptest.NewUnstartedServer(handler)
	upstream.EnableHTTP2 = upstreamH2
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	cert, key := interceptionTestCA()
	certs := ca.NewCache(cert, key)
	p := newProxyHandler(certs, ca.EncodeCertPEM(cert))
	p.baselineRules.Store(rules)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	p.transport.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
	p.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, upstream.Listener.Addr().String())
	}
	t.Cleanup(p.transport.CloseIdleConnections)
	roots = x509.NewCertPool()
	roots.AddCert(cert)
	env := &interceptedEnv{proxy: p, upstream: upstream, roots: roots, mode: mode}
	if mode == "connect" {
		server := httptest.NewServer(p)
		env.address = server.Listener.Addr().String()
		t.Cleanup(server.Close)
		return env
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	env.address, env.cancel, env.done = ln.Addr().String(), func() { cancel(); ln.Close() }, done
	go func() {
		defer close(done)
		serveTransparentTLSContext(ctx, ln, p, certs, "portal.invalid", nil, newCATrustTracker())
	}()
	t.Cleanup(func() {
		cancel()
		ln.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("transparent listener did not stop")
		}
	})
	return env
}

func TestInterceptedFixtureCertificates(t *testing.T) {
	a := startInterceptedEnv(t, "connect", true, http.NotFoundHandler(), nil)
	b := startInterceptedEnv(t, "transparent", true, http.NotFoundHandler(), nil)
	if !a.proxy.certs.CACert.Equal(b.proxy.certs.CACert) {
		t.Fatal("interception fixtures generated separate test CAs")
	}
	if a.proxy.certs == b.proxy.certs || a.roots == b.roots {
		t.Fatal("fixtures share a mutable certificate cache or trust pool")
	}
	first := a.dial(t, false).ConnectionState().PeerCertificates[0]
	second := b.dial(t, false).ConnectionState().PeerCertificates[0]
	if first.Equal(second) {
		t.Fatal("independent proxies served the same leaf certificate for example.com")
	}
}

func (e *interceptedEnv) dial(t *testing.T, h2 bool) *tls.Conn {
	t.Helper()
	return e.dialPort(t, h2, "443")
}

func (e *interceptedEnv) dialPort(t *testing.T, h2 bool, port string) *tls.Conn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", e.address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	var tunnel net.Conn = raw
	if e.mode == "connect" {
		tunnel = &earlyHelloConn{Conn: raw, target: net.JoinHostPort("example.com", port)}
	}
	protocols := []string{"http/1.1"}
	if h2 {
		protocols = []string{"h2", "http/1.1"}
	}
	conn := tls.Client(tunnel, &tls.Config{RootCAs: e.roots, ServerName: "example.com", NextProtos: protocols})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if h2 && conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("downstream ALPN = %q, want h2", conn.ConnectionState().NegotiatedProtocol)
	}
	return conn
}

func interceptedHTTP2Transport(t *testing.T, conn *tls.Conn) *http.Transport {
	t.Helper()
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	var dialed atomic.Bool
	tr := &http.Transport{
		Protocols:       protocols,
		MaxConnsPerHost: 1,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			if dialed.Swap(true) {
				return nil, fmt.Errorf("test requires reuse of one intercepted connection")
			}
			return conn, nil
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

func interceptedRequest(t *testing.T, conn *tls.Conn, h2 bool) func(string) (*http.Response, error) {
	t.Helper()
	if h2 {
		tr := interceptedHTTP2Transport(t, conn)
		return func(path string) (*http.Response, error) {
			req, _ := http.NewRequest("GET", "https://example.com"+path, nil)
			return tr.RoundTrip(req)
		}
	}
	reader := bufio.NewReader(conn)
	return func(path string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", "https://example.com"+path, nil)
		if err := req.Write(conn); err != nil {
			return nil, err
		}
		return http.ReadResponse(reader, req)
	}
}

func readIntercepted(t *testing.T, get func(string) (*http.Response, error), path string) (*http.Response, string) {
	t.Helper()
	resp, err := get(path)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("response did not complete within connection deadline: %v", err)
	}
	return resp, string(body)
}

// INT-03, FLT-01, FLT-02, SEC-01, INT-02: each hop negotiates independently.
func TestInterceptedHTTP2ProtocolMatrix(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		for _, up := range []bool{false, true} {
			for _, down := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/upstream_h2=%t/downstream_h2=%t", mode, up, down), func(t *testing.T) {
					rules := blocklist.NewRuleSet()
					rules.AddLine("/ads/tracking.js")
					rules.AddLine("example.com##.advert")
					var blockedHits atomic.Int32
					env := startInterceptedEnv(t, mode, up, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/ads/tracking.js" {
							blockedHits.Add(1)
						}
						w.Header().Set("X-Upstream-Protocol", fmt.Sprint(r.ProtoMajor))
						w.Header().Set("Content-Type", "text/html")
						io.WriteString(w, "<html><head></head><body><div class=\"advert\">ad</div>content</body></html>")
					}), rules)
					conn := env.dial(t, down)
					get := interceptedRequest(t, conn, down)
					resp, body := readIntercepted(t, get, "/page")
					wantUp := "1"
					if up {
						wantUp = "2"
					}
					if got := resp.Header.Get("X-Upstream-Protocol"); got != wantUp {
						t.Errorf("upstream protocol = %s, want %s", got, wantUp)
					}
					if !strings.Contains(body, "display: none !important") || !strings.Contains(body, "content") {
						t.Errorf("HTML filtering/content missing: %s", body)
					}
					resp, _ = readIntercepted(t, get, "/ads/tracking.js")
					if resp.StatusCode != http.StatusNoContent || blockedHits.Load() != 0 {
						t.Errorf("blocked response=%d, upstream hits=%d", resp.StatusCode, blockedHits.Load())
					}
				})
			}
		}
	}
}

// #39: overlapping streams must complete on one intercepted TLS connection.
func TestInterceptedHTTP2Multiplexing(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		t.Run(mode, func(t *testing.T) {
			both := make(chan struct{})
			origins := make(chan string, 2)
			var active atomic.Int32
			env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				origins <- fmt.Sprintf("%d/%s", r.ProtoMajor, r.RemoteAddr)
				if active.Add(1) == 2 {
					close(both)
				}
				select {
				case <-both:
					io.WriteString(w, "concurrent")
				case <-r.Context().Done():
				}
			}), nil)
			get := interceptedRequest(t, env.dial(t, true), true)
			results := make(chan error, 2)
			for range 2 {
				go func() {
					resp, err := get("/overlap")
					if err == nil {
						body, e := io.ReadAll(resp.Body)
						resp.Body.Close()
						err = e
						if err == nil && string(body) != "concurrent" {
							err = fmt.Errorf("body=%q", body)
						}
					}
					results <- err
				}()
			}
			for range 2 {
				select {
				case err := <-results:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("multiplexed requests stalled")
				}
			}
			first, second := <-origins, <-origins
			if !strings.HasPrefix(first, "2/") || first != second {
				t.Errorf("upstream requests did not multiplex on one HTTP/2 connection: %q, %q", first, second)
			}
		})
	}
}

// #39, INT-02: an HTTP/2 END_STREAM must become a bounded HTTP/1.1
// response, even without Content-Length. A second request proves keep-alive
// framing instead of merely relying on the proxy closing the connection.
func TestInterceptedHTTP2UnknownLengthFraming(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		for _, kind := range []string{"binary", "html", "filtered_html"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				var rules *blocklist.RuleSet
				if kind == "filtered_html" {
					rules = blocklist.NewRuleSet()
					rules.AddLine("example.com##.advert")
				}
				payload := "<html><head></head><body><div class=\"advert\">ad</div>" + strings.Repeat("x", 8192) + "complete</body></html>"
				env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("X-Upstream-Protocol", fmt.Sprint(r.ProtoMajor))
					contentType := "application/octet-stream"
					if kind != "binary" {
						contentType = "text/html"
					}
					w.Header().Set("Content-Type", contentType)
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush() // Suppress automatic Content-Length on both protocols.
					io.WriteString(w, payload)
				}), rules)
				get := interceptedRequest(t, env.dial(t, false), false)
				for range 2 {
					resp, body := readIntercepted(t, get, "/unknown-length")
					if resp.Header.Get("X-Upstream-Protocol") != "2" {
						t.Error("regression requires an HTTP/2 upstream response")
					}
					if !strings.Contains(body, "complete") {
						t.Errorf("body truncated: %q", body)
					}
					if kind != "filtered_html" && body != payload {
						t.Errorf("passthrough body changed: got %d bytes, want %d", len(body), len(payload))
					}
					if kind == "filtered_html" && !strings.Contains(body, "display: none !important") {
						t.Error("missing CSS injection")
					}
				}
			})
		}
	}
}

// #39: disconnecting either protocol cancels a pending upstream request.
func TestInterceptedHTTP2DisconnectCancelsUpstream(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/h2=%t", mode, h2), func(t *testing.T) {
				started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
				env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					close(started)
					select {
					case <-r.Context().Done():
						close(canceled)
					case <-release:
					}
				}), nil)
				t.Cleanup(func() { close(release) })
				conn := env.dial(t, h2)
				get := interceptedRequest(t, conn, h2)
				done := make(chan struct{})
				go func() {
					defer close(done)
					resp, _ := get("/stalled")
					if resp != nil {
						resp.Body.Close()
					}
				}()
				select {
				case <-started:
				case <-time.After(2 * time.Second):
					t.Fatal("upstream not reached")
				}
				conn.Close()
				select {
				case <-canceled:
				case <-time.After(time.Second):
					t.Error("disconnect did not cancel upstream")
				}
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Error("client request did not stop")
				}
			})
		}
	}
}

// #39: transparent shutdown must stop active HTTP/2 streams and listener work.
func TestInterceptedHTTP2Shutdown(t *testing.T) {
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	env := startInterceptedEnv(t, "transparent", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-release:
		}
	}), nil)
	t.Cleanup(func() { close(release) })
	get := interceptedRequest(t, env.dial(t, true), true)
	go func() {
		resp, _ := get("/stalled")
		if resp != nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream not reached")
	}
	env.cancel()
	select {
	case <-env.done:
	case <-time.After(time.Second):
		t.Error("shutdown did not finish")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Error("shutdown did not cancel upstream")
	}
}

// BRW-03, #39: RFC 6455 upgrades still use HTTP/1.1, even after an HTTP/2
// connection to the same origin has entered the upstream pool.
func TestInterceptedHTTP2WebSocketFallback(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		t.Run(mode, func(t *testing.T) {
			env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ws" {
					wsEchoHandler(w, r)
					return
				}
				io.WriteString(w, fmt.Sprint(r.ProtoMajor))
			}), nil)
			conn := env.dial(t, false)
			get := interceptedRequest(t, conn, false)
			_, body := readIntercepted(t, get, "/prime")
			if body != "2" {
				t.Errorf("priming upstream protocol=%s, want 2", body)
			}
			req, _ := http.NewRequest("GET", "https://example.com/ws", nil)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set("Sec-WebSocket-Version", "13")
			// Pipeline the first frame with the upgrade. net/http may buffer
			// it while parsing the request; hijacking must preserve those bytes.
			var upgrade bytes.Buffer
			if err := req.Write(&upgrade); err != nil {
				t.Fatal(err)
			}
			if err := writeMaskedWSFrame(&upgrade, []byte("echo")); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(upgrade.Bytes()); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 101 {
				t.Fatalf("upgrade status=%d", resp.StatusCode)
			}
			if resp.Header.Get("Sec-WebSocket-Accept") != computeWebSocketAccept(req.Header.Get("Sec-WebSocket-Key")) {
				t.Fatal("invalid upgrade response")
			}
			frame, err := readWSFrame(reader)
			if err != nil || string(frame.payload) != "echo" {
				t.Fatalf("echo frame=%v, err=%v", frame, err)
			}
		})
	}
}

// SEC-01, #39: HTTP/2 negotiation cannot turn an untrusted upstream into a
// successful proxied response. Keep client-side verification enabled as well.
func TestInterceptedHTTP2RejectsUntrustedUpstream(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		for _, fault := range []string{"untrusted_root", "wrong_hostname"} {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				var hits atomic.Int32
				env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }), nil)
				if fault == "untrusted_root" {
					env.proxy.transport.TLSClientConfig.RootCAs = x509.NewCertPool()
				} else {
					env.proxy.transport.TLSClientConfig.ServerName = "wrong.invalid"
				}
				get := interceptedRequest(t, env.dial(t, true), true)
				resp, err := get("/untrusted")
				if resp != nil {
					defer resp.Body.Close()
				}
				if err == nil && resp.StatusCode < 500 {
					t.Errorf("untrusted upstream accepted: %d", resp.StatusCode)
				}
				if hits.Load() != 0 {
					t.Fatal("request reached untrusted upstream")
				}
			})
		}
	}
}

// INT-03: resetting one stream must cancel its upstream work without closing
// the shared intercepted connection or interrupting another stream.
func TestInterceptedHTTP2StreamCancellation(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		t.Run(mode, func(t *testing.T) {
			started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/stalled" {
					io.WriteString(w, "survives")
					return
				}
				close(started)
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-release:
				}
			}), nil)
			t.Cleanup(func() { close(release) })
			tr := interceptedHTTP2Transport(t, env.dial(t, true))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/stalled", nil)
				resp, err := tr.RoundTrip(req)
				if resp != nil {
					resp.Body.Close()
				}
				done <- err
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("stalled stream not started")
			}
			get := func(path string) (*http.Response, error) {
				req, _ := http.NewRequest("GET", "https://example.com"+path, nil)
				return tr.RoundTrip(req)
			}
			_, body := readIntercepted(t, get, "/other")
			if body != "survives" {
				t.Fatal("other stream did not complete")
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Error("canceled request succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("stream cancellation did not return")
			}
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Error("stream cancellation did not reach upstream")
			}
			_, body = readIntercepted(t, get, "/after-cancel")
			if body != "survives" {
				t.Fatal("connection unusable after stream reset")
			}
		})
	}
}

// BRW-03, INT-03: hijacked connections participate in connection teardown.
func TestInterceptedHTTP2WebSocketLifecycle(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		t.Run(mode, func(t *testing.T) {
			ended := make(chan struct{})
			env := startInterceptedEnv(t, mode, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(ended)
				wsEchoHandler(w, r)
			}), nil)
			conn := env.dial(t, false)
			req, _ := http.NewRequest("GET", "https://example.com/ws", nil)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set("Sec-WebSocket-Version", "13")
			if err := req.Write(conn); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 101 {
				t.Fatalf("upgrade=%d", resp.StatusCode)
			}
			if mode == "transparent" {
				env.cancel()
				select {
				case <-env.done:
				case <-time.After(time.Second):
					t.Error("upgrade prevented shutdown")
				}
			} else {
				conn.Close()
			}
			select {
			case <-ended:
			case <-time.After(time.Second):
				t.Error("upgraded upstream connection leaked")
			}
		})
	}
}
