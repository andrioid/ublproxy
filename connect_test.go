package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
