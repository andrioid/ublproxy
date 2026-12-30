package main

import (
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ublproxy/internal/blocklist"
)

// clientIPFromRequest extracts the IP address from the request's RemoteAddr.
// The result is normalized so that IPv4-mapped IPv6 addresses (e.g.
// "::ffff:192.168.1.5") are returned as plain IPv4 ("192.168.1.5").
// Without this, session lookups can fail when the portal auth request
// arrives on a different address family than the proxy CONNECT request.
func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return normalizeIP(r.RemoteAddr)
	}
	return normalizeIP(host)
}

// normalizeIP parses an IP string and returns its canonical form.
// IPv4-mapped IPv6 addresses are unwrapped to plain IPv4.
func normalizeIP(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil {
		return raw
	}
	// Unmap IPv4-mapped IPv6 (e.g. ::ffff:192.168.1.5 -> 192.168.1.5)
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// Headers that must not be forwarded between hops.
// https://www.rfc-editor.org/rfc/rfc2616#section-13.5.1
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"TE",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func (p *proxyHandler) handleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := matchContextFromRequest(r)
	clientIP := clientIPFromRequest(r)
	credID := p.credentialForIP(clientIP)

	// Apply $removeparam rules to strip tracking query parameters
	targetURL := p.applyRemoveParams(clientIP, r.URL.String(), ctx)
	if targetURL != r.URL.String() {
		parsed, err := url.Parse(targetURL)
		if err == nil {
			r.URL = parsed
		}
	}

	if rule, blocked := p.blockingDecision(clientIP, r.URL.String(), ctx); blocked {
		p.logActivity(ActivityBlocked, r.URL.Hostname(), r.URL.String(), rule, clientIP, credID)
		logBlocked(r.URL.Hostname(), r.URL.String(), rule.Text, clientIP, credID)
		// Serve neutered resource if a $redirect directive matches
		if name, ok := p.matchRedirect(clientIP, r.URL.String(), ctx); ok {
			if serveRedirectResource(w, name) {
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// WebSocket and other protocol upgrades need special handling
	if isWebSocketUpgrade(r.Header) {
		p.handleHTTPUpgrade(w, r)
		return
	}

	start := time.Now()

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
	if err != nil {
		logError("http/new-request", err, clientIP, credID)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// The incoming body is wrapped by net/http, so NewRequest cannot infer
	// its length. Preserve known lengths and leave streamed uploads unknown.
	outReq.ContentLength = r.ContentLength
	// A wrapped HTTP/2 body can be known-empty. On client requests, a
	// nonnil Body plus length zero means unknown unless Body is NoBody.
	if r.ContentLength == 0 {
		outReq.Body = http.NoBody
	}
	copyHeaders(outReq.Header, r.Header)
	removeHopByHopHeaders(outReq.Header)

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		logError("http/roundtrip", err, clientIP, credID)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Block based on response headers ($header= rules)
	if rule, blocked := p.headerBlockingDecision(clientIP, r.URL.String(), ctx, resp.Header); blocked {
		resp.Body.Close()
		p.logActivity(ActivityBlocked, r.URL.Hostname(), r.URL.String(), rule, clientIP, credID)
		logBlocked(r.URL.Hostname(), r.URL.String(), rule.Text, clientIP, credID)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Inject $csp and $permissions response headers
	p.logActivity(ActivityAllowed, r.URL.Hostname(), r.URL.String(), "", clientIP, credID)
	p.applyModifierHeaders(resp, clientIP, r.URL.String(), ctx)

	// Replace ad elements in HTML responses (skip HEAD — no body to modify).
	if r.Method != http.MethodHead {
		if modified, stats := p.applyElementHiding(resp, r.URL.Hostname(), clientIP); stats.Modified {
			copyHeaders(w.Header(), resp.Header)
			removeHopByHopHeaders(w.Header())
			w.WriteHeader(resp.StatusCode)
			w.Write(modified)
			logRequest(r.Method, r.URL.String(), resp.StatusCode, time.Since(start), clientIP, credID)
			return
		}
	}

	copyHeaders(w.Header(), resp.Header)
	removeHopByHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	copyResponseBody(w, resp)

	logRequest(r.Method, r.URL.String(), resp.StatusCode, time.Since(start), clientIP, credID)
}

// copyResponseBody keeps stream latency low without forcing flushes for
// ordinary known-length downloads. Like net/http/httputil.ReverseProxy, SSE
// and unknown-length responses are streams and flush headers and each write.
func copyResponseBody(w http.ResponseWriter, resp *http.Response) {
	var destination io.Writer = w
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/event-stream" || resp.ContentLength < 0 {
		controller := http.NewResponseController(w)
		if err := controller.Flush(); err != nil {
			panic(http.ErrAbortHandler)
		}
		destination = &flushingResponseWriter{writer: w, controller: controller}
	}
	if _, err := io.Copy(destination, resp.Body); err != nil {
		// Headers may already be on the wire. Abort instead of letting the
		// server send a final chunk or END_STREAM that would certify a
		// truncated upstream body as a complete response (INT-02, INT-03).
		panic(http.ErrAbortHandler)
	}
}

type flushingResponseWriter struct {
	writer     io.Writer
	controller *http.ResponseController
}

func (w *flushingResponseWriter) Write(body []byte) (int, error) {
	n, err := w.writer.Write(body)
	if err != nil {
		return n, err
	}
	return n, w.controller.Flush()
}

// handleHTTPUpgrade handles WebSocket and other protocol upgrade requests
// over plain HTTP. It preserves the upgrade headers, sends the request to
// the upstream, and if the upstream responds with 101, hijacks both sides
// and does bidirectional copy.
func (p *proxyHandler) handleHTTPUpgrade(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromRequest(r)
	credID := p.credentialForIP(clientIP)

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
	if err != nil {
		logError("http/upgrade/new-request", err, clientIP, credID)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// The incoming body is wrapped by net/http, so NewRequest cannot infer
	// its length. Preserve known lengths and leave streamed uploads unknown.
	outReq.ContentLength = r.ContentLength
	// A wrapped HTTP/2 body can be known-empty. On client requests, a
	// nonnil Body plus length zero means unknown unless Body is NoBody.
	if r.ContentLength == 0 {
		outReq.Body = http.NoBody
	}
	copyHeaders(outReq.Header, r.Header)
	removeHopByHopHeaders(outReq.Header)

	// Re-add the upgrade headers that were stripped as hop-by-hop
	outReq.Header.Set("Connection", "Upgrade")
	outReq.Header.Set("Upgrade", r.Header.Get("Upgrade"))

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		logError("http/upgrade/roundtrip", err, clientIP, credID)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// Not a 101 — fall back to normal response handling
		defer resp.Body.Close()
		copyHeaders(w.Header(), resp.Header)
		removeHopByHopHeaders(w.Header())
		w.WriteHeader(resp.StatusCode)
		copyResponseBody(w, resp)
		return
	}

	// Get the raw upstream connection from the response body
	upstreamConn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		http.Error(w, "upstream does not support hijacking", http.StatusInternalServerError)
		return
	}
	defer upstreamConn.Close()

	// Hijack the client connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		logError("http/upgrade/hijack", err, clientIP, credID)
		return
	}
	defer clientConn.Close()

	// Write the 101 response to the client
	resp.Body = nil // don't write the body, just headers
	resp.Write(clientConn)
	clientBuf.Flush()

	// Bidirectional copy between client and upstream
	bidirectionalCopy(withBufferedData(clientConn, clientBuf.Reader), upstreamConn)
}

// matchContextFromRequest builds a MatchContext from the HTTP request.
// Resource type comes from ping headers, Sec-Fetch-Dest, Accept, or the URL
// extension. Party comes from Sec-Fetch-Site when present. The page domain
// comes from Referer, falling back to Origin (sent on CORS and POST requests).
func matchContextFromRequest(req *http.Request) blocklist.MatchContext {
	ctx := blocklist.MatchContext{
		ResourceType: blocklist.InferResourceType(req),
		Method:       req.Method,
	}
	switch strings.ToLower(req.Header.Get("Sec-Fetch-Site")) {
	case "same-origin", "same-site", "none":
		ctx.Party = blocklist.PartyFirst
	case "cross-site":
		ctx.Party = blocklist.PartyThird
	}
	if host := hostFromHeaderURL(req.Header.Get("Referer")); host != "" {
		ctx.PageDomain = host
	} else {
		ctx.PageDomain = hostFromHeaderURL(req.Header.Get("Origin"))
	}
	return ctx
}

// hostFromHeaderURL returns the hostname of a URL-valued header such as
// Referer or Origin, or "" when absent, opaque ("null"), or unparseable.
func hostFromHeaderURL(v string) string {
	if v == "" || v == "null" {
		return ""
	}
	parsed, err := url.Parse(v)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func copyHeaders(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func removeHopByHopHeaders(h http.Header) {
	for _, header := range hopByHopHeaders {
		h.Del(header)
	}
}
