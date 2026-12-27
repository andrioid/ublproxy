package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"ublproxy/internal/blocklist"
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
	if rule, blocked := p.hostBlockingRule(clientIP, host); blocked {
		p.logActivity(ActivityBlocked, host, "", rule, clientIP, credID)
		logBlocked(host, "", rule, clientIP, credID)
		// 403 rather than 204: browsers treat any 2xx as an open tunnel and hang.
		http.Error(w, "blocked", http.StatusForbidden)
		return
	}

	// Host-level @@ exception: tunnel traffic directly without MITM.
	// The proxy never sees the plaintext — the client's TLS session
	// goes straight to the upstream server.
	if p.isHostExcepted(clientIP, host) {
		p.logActivity(ActivityPassthrough, host, "", "@@||"+host+"^", clientIP, credID)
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

	// If the outer connection is plain HTTP (r.TLS == nil), mark as insecure
	// so the picker bootstrap script is not injected.
	insecure := r.TLS == nil
	p.proxyTLSRequests(context.Background(), tlsClientConn, host, port, clientIP, credID, insecure)
}

// withBufferedData returns a connection that replays data the HTTP server had
// already read from the client when the connection was hijacked. The server
// reads ahead in the background, so this can include the start of the TLS
// ClientHello.
func withBufferedData(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &replayConn{Conn: conn, reader: br}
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

// proxyTLSRequests reads HTTP requests from the intercepted client TLS
// connection and forwards them to the upstream server. Supports keep-alive
// by looping until the client closes the connection or an error occurs.
// When insecure is true the outer proxy connection is plain HTTP, so the
// picker bootstrap script is not injected.
func (p *proxyHandler) proxyTLSRequests(connCtx context.Context, clientTLS *tls.Conn, host, port, clientIP, credID string, insecure bool) {
	clientReader := bufio.NewReader(clientTLS)

	for {
		req, err := http.ReadRequest(clientReader)
		if err != nil {
			if err != io.EOF {
				logError("connect/read-request", err, clientIP, credID)
			}
			return
		}

		// Transparent shutdown must cancel upstream waits as well as closing the
		// client socket, so pending setup hints can flush before database shutdown.
		req = req.WithContext(connCtx)

		targetURL := "https://" + host + req.URL.String()

		// URL-level blocking for pattern rules (hostname was already
		// checked at CONNECT time; this catches path-specific rules)
		ctx := matchContextFromRequest(req)

		// Apply $removeparam rules to strip tracking query parameters
		if cleaned := p.applyRemoveParams(clientIP, targetURL, ctx); cleaned != targetURL {
			targetURL = cleaned
			if parsed, err := url.Parse(cleaned); err == nil {
				req.URL = parsed
			}
		}

		if rule, blocked := p.blockingRule(clientIP, targetURL, ctx); blocked {
			p.logActivity(ActivityBlocked, host, targetURL, rule, clientIP, credID)
			logBlocked(host, targetURL, rule, clientIP, credID)
			req.Body.Close()

			// Serve neutered resource if a $redirect directive matches
			resp := &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
			}
			if name, ok := p.matchRedirect(clientIP, targetURL, ctx); ok {
				if res, found := blocklist.LookupRedirectResource(name); found {
					resp.StatusCode = http.StatusOK
					if res.ContentType != "" {
						resp.Header.Set("Content-Type", res.ContentType)
					}
					resp.Body = io.NopCloser(bytes.NewReader(res.Body))
					resp.ContentLength = int64(len(res.Body))
				}
			}

			resp.Write(clientTLS)
			continue
		}

		upgradeReq := isWebSocketUpgrade(req.Header)

		start := time.Now()
		req.URL.Scheme = "https"
		req.URL.Host = net.JoinHostPort(host, port)
		req.RequestURI = ""

		removeHopByHopHeaders(req.Header)

		// Re-add upgrade headers that were stripped as hop-by-hop
		if upgradeReq {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}

		resp, err := p.transport.RoundTrip(req)
		if err != nil {
			logError("connect/roundtrip", err, clientIP, credID)
			return
		}

		// WebSocket upgrade: switch to bidirectional copy
		if upgradeReq && resp.StatusCode == http.StatusSwitchingProtocols {
			upstreamConn, ok := resp.Body.(io.ReadWriteCloser)
			if !ok {
				resp.Body.Close()
				logError("connect/upgrade", io.ErrUnexpectedEOF, clientIP, credID)
				return
			}
			defer upstreamConn.Close()

			resp.Body = nil
			resp.Write(clientTLS)

			logRequest(req.Method, targetURL+" [websocket]", resp.StatusCode, time.Since(start), clientIP, credID)

			// clientReader may have buffered bytes past the HTTP request,
			// so we read from it (not raw clientTLS). Writes go to clientTLS.
			bidirectionalCopy(&readerWriter{r: clientReader, w: clientTLS}, upstreamConn)
			return
		}

		// Block based on response headers ($header= rules)
		if rule, blocked := p.headerBlockingRule(clientIP, targetURL, ctx, resp.Header); blocked {
			resp.Body.Close()
			p.logActivity(ActivityBlocked, host, targetURL, rule, clientIP, credID)
			logBlocked(host, targetURL, rule, clientIP, credID)
			blocked := &http.Response{
				StatusCode: http.StatusNoContent,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
			}
			blocked.Write(clientTLS)
			continue
		}

		// Inject $csp and $permissions response headers
		p.applyModifierHeaders(resp, clientIP, targetURL, ctx)

		// Replace ad elements in HTML responses (skip HEAD — no body to modify)
		if req.Method != http.MethodHead {
			if modified, stats := p.applyElementHiding(resp, host, clientIP, insecure); stats.Modified {
				resp.Body.Close()
				resp.Body = io.NopCloser(bytes.NewReader(modified))
				resp.ContentLength = int64(len(modified))
				resp.Header.Del("Content-Length")
				resp.Header.Set(statsHeaderName, stats.header())
			}
		}

		if err := resp.Write(clientTLS); err != nil {
			resp.Body.Close()
			logError("connect/write-response", err, clientIP, credID)
			return
		}
		resp.Body.Close()

		logRequest(req.Method, targetURL, resp.StatusCode, time.Since(start), clientIP, credID)

		if resp.Close {
			return
		}
	}
}
