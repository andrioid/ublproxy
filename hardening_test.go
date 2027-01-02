package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/ca"
)

func hardeningProxy(t *testing.T) *proxyHandler {
	t.Helper()
	caCert, caKey, err := ca.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p := newProxyHandler(ca.NewCache(caCert, caKey), ca.EncodeCertPEM(caCert))
	p.portalOrigin = "https://proxy.lan:8443"
	p.httpOrigin = "http://192.168.1.5:8080"
	p.portalIPs = []net.IP{net.ParseIP("192.168.1.5"), net.ParseIP("fd00::5")}
	return p
}

// SEC-10: only ublproxy's own setup page may read the setup check. Any other
// origin gets no CORS grant, so its fetch fails exactly like an unreachable
// host and it can't confirm an installation.
func TestSEC10SetupVerifyOnlyGrantsSetupOrigins(t *testing.T) {
	p := hardeningProxy(t)
	h := &portalHandler{proxy: p}
	verify := func(origin string) string {
		req := httptest.NewRequest("GET", "/api/setup/verify", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Header().Get("Access-Control-Allow-Origin")
	}

	for _, origin := range []string{
		"http://192.168.1.5:8080",
		"http://proxy.lan:8080",
		"http://PROXY.LAN:8080",
		"http://[fd00::5]:8080",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
	} {
		if got := verify(origin); got != origin {
			t.Errorf("setup origin %q: Access-Control-Allow-Origin = %q", origin, got)
		}
	}
	for _, origin := range []string{
		"",
		"null",
		"https://evil.example",
		"http://evil.example:8080",
		"http://192.168.1.5:9999",
		"https://192.168.1.5:8080",
		"http://192.168.1.6:8080",
		"http://proxy.lan.evil.example:8080",
		"http://192.168.1.5:8080/path",
	} {
		if got := verify(origin); got != "" {
			t.Errorf("origin %q was granted access: %q", origin, got)
		}
	}
}

// SEC-10: a hostname configured with a trailing dot still matches the
// origin the setup page sends.
func TestSEC10SetupVerifyAcceptsTrailingDotHostname(t *testing.T) {
	p := hardeningProxy(t)
	p.portalOrigin = "https://proxy.lan.:8443"
	p.httpOrigin = "http://proxy.lan.:8080"
	for _, origin := range []string{"http://proxy.lan.:8080", "http://proxy.lan:8080"} {
		if !p.isSetupOrigin(origin) {
			t.Errorf("setup origin %q rejected", origin)
		}
	}
}

// SEC-10: portal and setup responses are only for their own origin, so other
// sites can't load them as scripts, images or styles to probe for ublproxy.
func TestSEC10PortalResponsesAreSameOriginOnly(t *testing.T) {
	p := hardeningProxy(t)
	p.api = testAPI(t)
	portal := &portalHandler{proxy: p, api: p.api}
	setup := &setupHandler{proxy: p, caCert: p.certs.CACert, caCertPEM: p.caCertPEM, portalOrigin: p.portalOrigin, httpOrigin: p.httpOrigin}
	transparent := &transparentHTTPHandler{proxy: p, trustTracker: newCATrustTracker(), portalHost: "proxy.lan"}

	check := func(name string, h http.Handler, host, path string) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("%s %s: Cross-Origin-Resource-Policy = %q (status %d)", name, path, got, rec.Code)
		}
	}
	for _, path := range []string{"/", "/rules", "/subscriptions", "/activity", "/users", "/setup",
		"/static/shared.js", "/static/shared.css", "/qr.png", "/ca.crt", "/proxy.pac", "/mobile.pac",
		"/ublproxy.mobileconfig", "/api/setup/verify", "/api/whoami", "/missing"} {
		check("portal", portal, "proxy.lan:8443", path)
	}
	for _, path := range []string{"/", "/setup", "/static/shared.js", "/qr.png", "/ca.crt", "/proxy.pac", "/missing"} {
		check("setup", setup, "192.168.1.5:8080", path)
	}
	for _, path := range []string{"/", "/static/shared.js", "/qr.png", "/ca.crt", "/missing"} {
		check("transparent", transparent, "proxy.lan", path)
	}
}

// SEC-10: the header is for ublproxy's own responses only; proxied sites keep
// their own cross-origin behaviour.
func TestSEC10ProxiedResponsesKeepTheirHeaders(t *testing.T) {
	env := startTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("image"))
	}), nil)
	for _, base := range []string{env.httpURL, env.httpsURL} {
		resp, err := env.httpClient(t).Get(base + "/img.png")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "" {
			t.Errorf("%s: proxied response got Cross-Origin-Resource-Policy %q", base, got)
		}
	}
}

// SEC-07: a page's script policy is relaxed only when a script is injected,
// and its style policy only when a style is injected.
func TestSEC07RelaxesOnlyInjectedKinds(t *testing.T) {
	const policy = "script-src 'self'; style-src 'self'"
	const page = `<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self'; style-src 'self'"></head><body><div class="ad">x</div></body></html>`

	for _, tc := range []struct {
		name, rule            string
		wantScript, wantStyle bool
	}{
		{"css only", "##.ad", false, true},
		{"scriptlet only", "example.com##+js(set-constant, a, b)", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := blocklist.NewRuleSet()
			rs.AddLine(tc.rule)
			p := &proxyHandler{sessions: newSessionMap()}
			p.baselineRules.Store(rs)
			resp := &http.Response{StatusCode: 200, Header: http.Header{
				"Content-Type":            {"text/html"},
				"Content-Security-Policy": {policy},
			}, Body: io.NopCloser(strings.NewReader(page))}
			body, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
			if !stats.Modified {
				t.Fatal("expected modification")
			}
			header := resp.Header.Get("Content-Security-Policy")
			meta := string(body)
			for _, d := range []struct {
				directive string
				want      bool
			}{{"script-src", tc.wantScript}, {"style-src", tc.wantStyle}} {
				gotHeader := directiveHasNonce(header, d.directive)
				if gotHeader != d.want {
					t.Errorf("header %s nonce = %v, want %v: %s", d.directive, gotHeader, d.want, header)
				}
				gotMeta := directiveHasNonce(strings.ReplaceAll(meta, "&#39;", "'"), d.directive)
				if gotMeta != d.want {
					t.Errorf("meta %s nonce = %v, want %v: %s", d.directive, gotMeta, d.want, meta)
				}
			}
		})
	}
}

func directiveHasNonce(policy, directive string) bool {
	i := strings.Index(policy, directive)
	if i < 0 {
		return false
	}
	rest := policy[i:]
	if end := strings.IndexAny(rest, ";\""); end >= 0 {
		rest = rest[:end]
	}
	return strings.Contains(rest, "'nonce-")
}

// SEC-05: the portal tells the user when an element-hiding rule can't be
// used, instead of saving a rule that would be skipped.
func TestSEC05APIRejectsUnsafeHidingRules(t *testing.T) {
	api := testAPI(t)
	token := registerAndGetToken(t, api)
	for rule, want := range map[string]int{
		"example.com##.ad":                                          http.StatusCreated,
		"||ads.example.com^":                                        http.StatusCreated,
		"example.com##a{} body{background:red}":                     http.StatusBadRequest,
		"example.com##.app:style(display:none!important)":           http.StatusCreated,
		"example.com##.app:style(display:none!important;opacity:0)": http.StatusBadRequest,
		"example.com##.ad:has-text(Sponsored)":                      http.StatusBadRequest,
		"##.ad /* swallow the selectors after me":                   http.StatusBadRequest,
	} {
		rec := doRequest(t, api, "POST", "/api/rules", map[string]string{"rule": rule}, token)
		if rec.Code != want {
			t.Errorf("%q: status %d, want %d: %s", rule, rec.Code, want, rec.Body.String())
		}
	}
}
