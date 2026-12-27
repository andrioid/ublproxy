package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"ublproxy/internal/blocklist"
)

// earlyHelloConn sends the CONNECT request and the first bytes of the TLS
// ClientHello in a single write, without waiting for the proxy's 200. The
// proxy's HTTP server then buffers part of the ClientHello before the
// connection is hijacked.
type earlyHelloConn struct {
	net.Conn
	target string
	sent   bool
	reader *bufio.Reader
}

func (c *earlyHelloConn) Write(p []byte) (int, error) {
	if c.sent {
		return c.Conn.Write(p)
	}
	c.sent = true
	connect := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", c.target, c.target)
	if _, err := c.Conn.Write(append([]byte(connect), p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *earlyHelloConn) Read(p []byte) (int, error) {
	if c.reader == nil {
		c.reader = bufio.NewReader(c.Conn)
		resp, err := http.ReadResponse(c.reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return 0, err
		}
		if resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("CONNECT status %d", resp.StatusCode)
		}
	}
	return c.reader.Read(p)
}

func earlyHelloHandshake(t *testing.T, env *testEnv, roots *x509.CertPool) error {
	t.Helper()
	proxyURL, err := url.Parse(env.proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", proxyURL.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))

	return tls.Client(&earlyHelloConn{Conn: conn, target: env.httpsHost()}, &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    roots,
	}).Handshake()
}

func TestConnectKeepsClientHelloBufferedBeforeHijack(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	t.Run("intercepted", func(t *testing.T) {
		env := startTestEnv(t, ok, nil)
		if err := earlyHelloHandshake(t, env, env.caPool); err != nil {
			t.Errorf("handshake with proxy: %v", err)
		}
	})

	t.Run("passthrough", func(t *testing.T) {
		rules := blocklist.NewRuleSet()
		rules.AddLine("@@||127.0.0.1^")
		env := startTestEnv(t, ok, rules)
		if err := earlyHelloHandshake(t, env, env.upstreamPool); err != nil {
			t.Errorf("handshake with upstream: %v", err)
		}
	})
}

// connectAs opens a CONNECT tunnel as clientIP, attempts a TLS handshake
// trusting only roots, and waits for the proxy to finish with the connection.
func (e *testEnv) connectAs(t *testing.T, clientIP string, roots *x509.CertPool) error {
	t.Helper()
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		r.RemoteAddr = net.JoinHostPort(clientIP, "12345")
		e.handler.ServeHTTP(w, r)
	}))
	defer server.Close()

	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	err = tls.Client(&earlyHelloConn{Conn: conn, target: e.httpsHost()}, &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    roots,
	}).Handshake()
	conn.Close()
	<-done
	return err
}

func TestConnectPassesThroughAfterFirstRejection(t *testing.T) {
	env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), nil)
	env.handler.handshakeTracker = newHandshakeTracker("portal.local", nil)
	// The test upstream listens on 127.0.0.1, which is normally excluded.
	delete(env.handler.handshakeTracker.excluded, "127.0.0.1")

	// upstreamPool trusts only the real upstream, like a cert-pinned app.
	if err := env.connectAs(t, "192.0.2.1", env.upstreamPool); err == nil {
		t.Fatal("first connection should be intercepted and rejected")
	}
	if err := env.connectAs(t, "192.0.2.1", env.upstreamPool); err != nil {
		t.Errorf("retry should reach the real upstream: %v", err)
	}
	if err := env.connectAs(t, "192.0.2.2", env.caPool); err != nil {
		t.Errorf("another client should still be intercepted: %v", err)
	}
}

// logHook calls fn for each log record with the given message.
type logHook struct {
	slog.Handler
	message string
	fn      func()
}

func (h *logHook) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.message {
		h.fn()
	}
	return h.Handler.Handle(ctx, r)
}

// checkTrippedWhenLogged verifies that the breaker has already tripped when
// the rejection is logged. Logging can be slow, and a client that retries
// meanwhile must not be intercepted again.
func checkTrippedWhenLogged(t *testing.T, message string, tracker *handshakeTracker, clientIP, host string, connect func() error) {
	t.Helper()
	var logged, tripped atomic.Bool
	original := slog.Default()
	defer slog.SetDefault(original)
	slog.SetDefault(slog.New(&logHook{
		Handler: slog.NewTextHandler(io.Discard, nil),
		message: message,
		fn: func() {
			logged.Store(true)
			tripped.Store(tracker.IsTripped(clientIP, host))
		},
	}))

	if err := connect(); err == nil {
		t.Fatal("connection should be intercepted and rejected")
	}
	if !logged.Load() {
		t.Fatalf("no %q log entry", message)
	}
	if !tripped.Load() {
		t.Error("the rejection was logged before it was recorded")
	}
}

func TestRejectionIsRecordedBeforeLogging(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	const client = "192.0.2.1"

	t.Run("explicit", func(t *testing.T) {
		env := startTestEnv(t, ok, nil)
		tracker := newHandshakeTracker("portal.local", nil)
		delete(tracker.excluded, "127.0.0.1")
		env.handler.handshakeTracker = tracker
		checkTrippedWhenLogged(t, "connect/client-tls", tracker, client, "127.0.0.1", func() error {
			return env.connectAs(t, client, env.upstreamPool)
		})
	})

	t.Run("transparent", func(t *testing.T) {
		env := startTransparentTestEnv(t, ok, nil)
		tracker := newHandshakeTracker(env.portalHost, nil)
		env.proxy.handshakeTracker = tracker
		checkTrippedWhenLogged(t, "transparent-tls/client-tls", tracker, client, "pinned.test", func() error {
			return env.connectAs(t, client, "pinned.test", env.upstreamPool)
		})
	})
}
