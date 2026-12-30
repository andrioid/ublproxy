package main

import (
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"

	qrcode "github.com/skip2/go-qrcode"

	"ublproxy/internal/mobileconfig"
)

//go:embed static/nav.gohtml
var navHTML string

//go:embed static/portal.gohtml
var portalHTML string

//go:embed static/rules.gohtml
var rulesHTML string

//go:embed static/network.gohtml
var networkHTML string

//go:embed static/network.js
var networkJS string

//go:embed static/activity-editor.js
var activityEditorJS string

//go:embed static/subscriptions.gohtml
var subscriptionsHTML string

//go:embed static/activity.gohtml
var activityHTML string

//go:embed static/users.gohtml
var usersHTML string

//go:embed static/shared.css
var sharedCSS string

//go:embed static/shared.js
var sharedJS string

//go:embed static/setup.gohtml
var setupHTML string

// parsePageTemplate parses an HTML page template together with the
// shared nav fragment so {{ template "nav" }} resolves in every page.
func parsePageTemplate(name, content string) *template.Template {
	t := template.Must(template.New(name).Parse(navHTML))
	return template.Must(t.Parse(content))
}

var (
	portalTmpl        = parsePageTemplate("portal", portalHTML)
	rulesTmpl         = parsePageTemplate("rules", rulesHTML)
	networkTmpl       = parsePageTemplate("network", networkHTML)
	subscriptionsTmpl = parsePageTemplate("subscriptions", subscriptionsHTML)
	activityTmpl      = parsePageTemplate("activity", activityHTML)
	usersTmpl         = parsePageTemplate("users", usersHTML)
	setupTmpl         = parsePageTemplate("setup", setupHTML)
)

// staticFiles maps /static/* paths to their embedded content and MIME type.
var staticFiles = map[string]struct {
	content     *string
	contentType string
}{
	"/static/shared.css":         {&sharedCSS, "text/css; charset=utf-8"},
	"/static/shared.js":          {&sharedJS, "application/javascript; charset=utf-8"},
	"/static/network.js":         {&networkJS, "application/javascript; charset=utf-8"},
	"/static/activity-editor.js": {&activityEditorJS, "application/javascript; charset=utf-8"},
}

// serveStaticFile serves an embedded static file if it matches the path.
// Returns true if the file was served.
func serveStaticFile(w http.ResponseWriter, path string) bool {
	entry, ok := staticFiles[path]
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", entry.contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(*entry.content))
	return true
}

// setupHandler serves the HTTP setup page, CA certificate, and mobile PAC
// file. It also accepts proxy traffic (CONNECT tunnels and HTTP forwarding)
// over plain HTTP for mobile devices that cannot use an HTTPS proxy.
// The API is not served here — it requires TLS on the HTTPS port.
type setupHandler struct {
	proxy        *proxyHandler
	caCert       *x509.Certificate
	caCertPEM    []byte
	portalOrigin string
	httpOrigin   string
}

func (s *setupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Proxy: CONNECT tunnels (mobile devices send HTTPS requests via HTTP proxy)
	if r.Method == http.MethodConnect {
		s.proxy.handleConnect(w, r)
		return
	}
	// Proxy: HTTP forward (absolute-URI requests through the proxy)
	if r.URL.Host != "" {
		s.proxy.handleHTTP(w, r)
		return
	}
	sameOriginOnly(w)
	if r.URL.Path == "/ca.crt" {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="ublproxy-ca.crt"`)
		w.WriteHeader(http.StatusOK)
		w.Write(s.caCertPEM)
		return
	}
	if r.URL.Path == "/ublproxy.mobileconfig" {
		pacURL := s.httpOrigin + "/mobile.pac"
		mobileconfig.Serve(w, s.caCert, pacURL)
		return
	}
	if r.URL.Path == "/proxy.pac" {
		s.handlePAC(w, r)
		return
	}
	if r.URL.Path == "/mobile.pac" {
		s.handleMobilePAC(w, r)
		return
	}
	if r.URL.Path == "/qr.png" {
		s.handleQR(w, r)
		return
	}
	if serveStaticFile(w, r.URL.Path) {
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/setup" {
		servePage(w, setupTmpl, setupData{PortalURL: s.portalOrigin, HttpOrigin: s.httpOrigin})
		return
	}
	http.NotFound(w, r)
}

type pacData struct {
	ProxyDirective string // "HTTPS" for desktop, "PROXY" for mobile
	ProxyHost      string // e.g. "myhost:9443"
}

// handlePAC serves a Proxy Auto-Configuration file that directs browsers
// to use the ublproxy HTTPS proxy for all non-local traffic.
func (s *setupHandler) handlePAC(w http.ResponseWriter, r *http.Request) {
	parsed, err := url.Parse(s.portalOrigin)
	if err != nil {
		http.Error(w, "misconfigured portal origin", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	pacTmpl.Execute(w, pacData{ProxyDirective: "HTTPS", ProxyHost: parsed.Host})
}

type setupData struct {
	PortalURL   string
	HttpOrigin  string
	Transparent bool
}

// setupPageData only advertises a portal origin that the visiting device can
// use. IP literals cannot verify through transparent TLS without SNI, and a
// remote browser's localhost refers to that browser rather than this server.
func setupPageData(r *http.Request, portalOrigin, httpOrigin string, transparent bool) setupData {
	data := setupData{PortalURL: portalOrigin, HttpOrigin: httpOrigin, Transparent: transparent}
	if !transparent {
		return data
	}
	origin, err := url.Parse(portalOrigin)
	if err != nil {
		data.PortalURL = ""
		return data
	}
	host := origin.Hostname()
	localHost := strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
	if ip := net.ParseIP(host); ip != nil {
		// Even local IP literals omit SNI on the transparent TLS listener.
		data.PortalURL = ""
		return data
	}
	if localHost {
		requestHost := (&url.URL{Host: r.Host}).Hostname()
		clientIP := net.ParseIP(clientIPFromRequest(r))
		requestIP := net.ParseIP(requestHost)
		localRequest := strings.EqualFold(strings.TrimSuffix(requestHost, "."), "localhost") || requestIP != nil && requestIP.IsLoopback()
		if clientIP == nil || !clientIP.IsLoopback() || !localRequest {
			data.PortalURL = ""
		}
	}
	return data
}

// sameOriginOnly marks a response from ublproxy itself (portal, setup page,
// API, setup files) as readable only by its own origin. Other sites then
// can't load it as a script, image or style to check whether ublproxy runs
// at an address they guessed (SEC-10). Navigations and downloads, such as
// opening the setup page or saving the CA certificate, are unaffected.
func sameOriginOnly(w http.ResponseWriter) {
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
}

// handleSetupVerify responds to /api/setup/verify on the HTTPS portal.
// If the fetch() from the setup wizard succeeds, the CA cert is trusted
// (the TLS handshake with the proxy's self-signed portal cert worked).
// The setup wizard on the HTTP port calls this cross-origin, so only the
// setup page's own origins get a CORS grant. For any other site the fetch
// fails just as it would for a host that isn't there (SEC-10).
func (p *proxyHandler) handleSetupVerify(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); p.isSetupOrigin(origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	}
	w.Header().Set("Vary", "Origin")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]bool{
		"ca_trusted": true,
	})
}

// isSetupOrigin reports whether origin is ublproxy's own setup page: plain
// HTTP on the setup port, reached by the configured hostname, the server's
// own addresses or loopback.
func (p *proxyHandler) isSetupOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.Host == "" || origin != "http://"+u.Host {
		return false
	}
	setup, err := url.Parse(p.httpOrigin)
	if err != nil || originPort(u) != originPort(setup) {
		return false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	sameHost := func(other string) bool { return strings.EqualFold(host, strings.TrimSuffix(other, ".")) }
	if sameHost("localhost") || sameHost(setup.Hostname()) {
		return true
	}
	if portal, err := url.Parse(p.portalOrigin); err == nil && sameHost(portal.Hostname()) {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, own := range p.portalIPs {
		if own.Equal(ip) {
			return true
		}
	}
	return false
}

func originPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	return "80"
}

// pacTmpl is the single PAC template used by both desktop and mobile.
// Desktop uses ProxyDirective "HTTPS host:port", mobile uses "PROXY host:port"
// because iOS/Android do not support the HTTPS PAC proxy type.
var pacTmpl = template.Must(template.New("pac").Parse(`function FindProxyForURL(url, host) {
  if (isPlainHostName(host) ||
      host === "localhost" || host === "127.0.0.1" || host === "::1") {
    return "DIRECT";
  }
  // Private/reserved networks — no reason to proxy local traffic.
  if (isInNet(host, "10.0.0.0", "255.0.0.0") ||
      isInNet(host, "172.16.0.0", "255.240.0.0") ||
      isInNet(host, "192.168.0.0", "255.255.0.0") ||
      isInNet(host, "169.254.0.0", "255.255.0.0") ||
      shExpMatch(host, "*.local")) {
    return "DIRECT";
  }
  // Captive portal / connectivity checks must bypass the proxy
  // so the OS can verify internet access after wifi connects.
  if (host === "captive.apple.com" ||
      host === "connectivitycheck.gstatic.com" ||
      host === "connectivitycheck.android.com" ||
      host === "clients3.google.com" ||
      host === "www.msftconnecttest.com" ||
      host === "dns.msftncsi.com" ||
      host === "detectportal.firefox.com") {
    return "DIRECT";
  }
  return "{{.ProxyDirective}} {{.ProxyHost}}";
}
`))

func (s *setupHandler) handleMobilePAC(w http.ResponseWriter, r *http.Request) {
	parsed, err := url.Parse(s.httpOrigin)
	if err != nil {
		http.Error(w, "misconfigured http origin", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	pacTmpl.Execute(w, pacData{ProxyDirective: "PROXY", ProxyHost: parsed.Host})
}

func (s *setupHandler) handleQR(w http.ResponseWriter, r *http.Request) {
	png, err := qrcode.Encode(s.httpOrigin, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "failed to generate QR code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	w.Write(png)
}

// handlePortal routes direct requests on the proxy listener (used by
// proxyHandler.ServeHTTP when r.URL.Host is empty). In production the
// proxy runs on the HTTPS port and direct requests go through
// portalHandler instead, but this path is still exercised by tests
// that create an httptest.NewServer with proxyHandler.
func (p *proxyHandler) handlePortal(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/ca.crt" {
		p.handlePortalCACert(w, r)
		return
	}
	if r.URL.Path == "/ublproxy.mobileconfig" {
		p.handleMobileconfig(w, r)
		return
	}
	if r.URL.Path == "/proxy.pac" {
		p.handlePAC(w, r)
		return
	}
	if r.URL.Path == "/mobile.pac" {
		p.handleMobilePAC(w, r)
		return
	}
	if r.URL.Path == "/qr.png" {
		p.handleQR(w, r)
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/setup" {
		p.handleSetup(w, r)
		return
	}
	http.NotFound(w, r)
}

func (p *proxyHandler) handlePAC(w http.ResponseWriter, r *http.Request) {
	parsed, err := url.Parse(p.portalOrigin)
	if err != nil {
		http.Error(w, "misconfigured portal origin", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	pacTmpl.Execute(w, pacData{ProxyDirective: "HTTPS", ProxyHost: parsed.Host})
}

func (p *proxyHandler) handleQR(w http.ResponseWriter, r *http.Request) {
	png, err := qrcode.Encode(p.httpOrigin, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "failed to generate QR code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	w.Write(png)
}

func (p *proxyHandler) handleMobilePAC(w http.ResponseWriter, r *http.Request) {
	parsed, err := url.Parse(p.httpOrigin)
	if err != nil {
		http.Error(w, "misconfigured http origin", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	pacTmpl.Execute(w, pacData{ProxyDirective: "PROXY", ProxyHost: parsed.Host})
}

func servePage(w http.ResponseWriter, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	tmpl.Execute(w, data)
}

func (p *proxyHandler) handlePortalIndex(w http.ResponseWriter, r *http.Request) {
	servePage(w, portalTmpl, nil)
}

func (p *proxyHandler) handlePortalRules(w http.ResponseWriter, r *http.Request) {
	// A visited page must not be able to overlay the confirmation button.
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	servePage(w, rulesTmpl, nil)
}

func (p *proxyHandler) handlePortalNetwork(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	servePage(w, networkTmpl, nil)
}

func (p *proxyHandler) handlePortalSubscriptions(w http.ResponseWriter, r *http.Request) {
	servePage(w, subscriptionsTmpl, nil)
}

func (p *proxyHandler) handlePortalActivity(w http.ResponseWriter, r *http.Request) {
	servePage(w, activityTmpl, nil)
}

func (p *proxyHandler) handlePortalUsers(w http.ResponseWriter, r *http.Request) {
	servePage(w, usersTmpl, nil)
}

func (p *proxyHandler) handleSetup(w http.ResponseWriter, r *http.Request) {
	servePage(w, setupTmpl, setupPageData(r, p.portalOrigin, p.httpOrigin, p.transparent))
}

func (p *proxyHandler) handleMobileconfig(w http.ResponseWriter, r *http.Request) {
	pacURL := p.httpOrigin + "/mobile.pac"
	if p.transparent {
		pacURL = ""
	}
	mobileconfig.Serve(w, p.certs.CACert, pacURL)
}

func (p *proxyHandler) handlePortalCACert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="ublproxy-ca.crt"`)
	w.WriteHeader(http.StatusOK)
	w.Write(p.caCertPEM)
}
