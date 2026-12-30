package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

func (p *proxyHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		// CONNECT targets should always have a port, but handle gracefully
		host = r.Host
		port = "443"
	}
	clientIP := clientIPFromRequest(r)
	credID := p.credentialForIP(clientIP)
	if rule, blocked := p.hostBlockingDecision(clientIP, host); blocked {
		p.logActivity(ActivityBlocked, host, "", rule, clientIP, credID)
		logBlocked(host, "", rule.Text, clientIP, credID)
		// 403 rather than 204: browsers treat any 2xx as an open tunnel and hang.
		http.Error(w, "blocked", http.StatusForbidden)
		return
	}

	// Host-level @@ exception: tunnel traffic directly without MITM.
	// The proxy never sees the plaintext — the client's TLS session
	// goes straight to the upstream server.
	if decision, excepted := p.passthroughDecision(clientIP, host); excepted {
		p.logActivity(ActivityPassthrough, host, "", decision, clientIP, credID)
		p.tunnelPassthrough(w, r, host, port, clientIP, credID)
		return
	}

	// Circuit breaker: skip MITM for hosts where this client recently
	// failed the handshake (likely cert-pinned).
	if p.handshakeTracker != nil && p.handshakeTracker.IsTripped(clientIP, host) {
		p.logActivity(ActivityAutoPassthrough, host, "", "auto-passthrough", clientIP, credID)
		logAutoPassthrough(host, clientIP, credID)
		p.tunnelPassthrough(w, r, host, port, clientIP, credID)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	// Tell the client the tunnel is established
	w.WriteHeader(http.StatusOK)

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		logError("connect/hijack", err, clientIP, credID)
		return
	}
	defer clientConn.Close()
	clientConn = withBufferedData(clientConn, clientBuf.Reader)

	tlsCert, err := p.certs.GetCert(host)
	if err != nil {
		logError("connect/cert", err, clientIP, credID)
		return
	}

	// TLS handshake with the client, presenting our dynamic cert.
	// Set a deadline to prevent slow/malicious clients from tying up goroutines.
	clientConn.SetDeadline(time.Now().Add(10 * time.Second))
	tlsClientConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*tlsCert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := tlsClientConn.Handshake(); err != nil {
		// Record before logging, so a quick retry is already passed through.
		if p.handshakeTracker != nil {
			p.handshakeTracker.RecordFailure(clientIP, host, err)
		}
		logError("connect/client-tls", err, clientIP, credID)
		return
	}
	defer tlsClientConn.Close()

	if p.handshakeTracker != nil {
		p.handshakeTracker.RecordSuccess(clientIP, host)
	}

	// Clear the deadline after successful handshake
	clientConn.SetDeadline(time.Time{})

	p.proxyTLSRequests(r.Context(), tlsClientConn, host, port, clientIP)
}

// withBufferedData returns a connection that replays data the HTTP server had
// already read from the client when the connection was hijacked. The server
// reads ahead in the background, so this can include the start of the TLS
// ClientHello.
func withBufferedData(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	// Read only the bytes already buffered through the original server's
	// reader. Later reads must use the hijacked socket directly: the inner
	// server uses read deadlines to stop background reads between requests,
	// which would otherwise cancel the outer CONNECT request's context.
	buffered := io.LimitReader(br, int64(br.Buffered()))
	return &replayConn{Conn: conn, reader: bufio.NewReader(io.MultiReader(buffered, conn))}
}

// tunnelPassthrough establishes a transparent TCP tunnel between the client
// and upstream server. No MITM, no cert generation, no request inspection.
// The proxy only sees connection metadata (hostname, timing, bytes transferred).
func (p *proxyHandler) tunnelPassthrough(w http.ResponseWriter, r *http.Request, host, port, clientIP, credID string) {
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		logError("passthrough/dial", err, clientIP, credID)
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		logError("passthrough/hijack", err, clientIP, credID)
		return
	}
	defer clientConn.Close()
	clientConn = withBufferedData(clientConn, clientBuf.Reader)

	logPassthrough(host, clientIP, credID)
	bidirectionalCopy(clientConn, upstream)
}

// proxyTLSRequests serves both negotiated protocols through the same HTTP
// handler. net/http owns downstream framing: an upstream HTTP/2 END_STREAM
// without Content-Length must still terminate an HTTP/1.1 response (#39).
func (p *proxyHandler) proxyTLSRequests(connCtx context.Context, clientTLS *tls.Conn, host, port, clientIP string) {
	listener := &singleConnListener{conn: clientTLS}
	var handlers sync.WaitGroup
	var lifecycle sync.Mutex
	stopped := false
	server := &http.Server{
		BaseContext: func(net.Listener) context.Context { return connCtx },
		IdleTimeout: 90 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			// HTTP/2 may still dispatch a stream while the connection closes.
			// Gate registration before waiting for handlers during teardown.
			lifecycle.Lock()
			if stopped {
				lifecycle.Unlock()
				return
			}
			handlers.Add(1)
			lifecycle.Unlock()
			defer handlers.Done()

			// Bind routing to the intercepted destination, not a stream's
			// :authority or an absolute-form URL supplied by the client.
			req.URL.Scheme = "https"
			req.URL.Host = net.JoinHostPort(host, port)
			// FLT-01: default HTTPS ports are implicit in canonical filtering
			// URLs. Keep nondefault CONNECT ports, and never trust :authority.
			if port == "443" {
				req.URL.Host = strings.TrimSuffix(req.URL.Host, ":443")
			}
			req.URL.User = nil
			req.Host = req.URL.Host
			req.RemoteAddr = net.JoinHostPort(clientIP, "0")
			p.handleHTTP(w, req)
		}),
	}
	// Server.Close does not own hijacked WebSocket connections. Closing the
	// TLS socket also releases upgrades when transparent shutdown cancels ctx.
	stop := context.AfterFunc(connCtx, func() { clientTLS.Close() })
	defer stop()
	server.Serve(listener)
	lifecycle.Lock()
	stopped = true
	lifecycle.Unlock()
	handlers.Wait()
}
