package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ONB-01, ONB-02: the advertised LAN URL must reach setup, while other
// private addresses and lookalike names remain ordinary upstream traffic.
func TestSetupPortalAddresses(t *testing.T) {
	env := startTransparentHTTPTestEnv(t)
	env.proxy.httpOrigin = "http://192.0.2.10:8080"
	h := &transparentHTTPHandler{proxy: env.proxy, trustTracker: env.trustTracker, portalHost: "localhost", portalIPs: []net.IP{net.ParseIP("2001:db8::1")}}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "upstream") }))
	defer upstream.Close()
	env.proxy.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(upstream.URL, "http://"))
	}
	for _, host := range []string{"192.0.2.10:8080", "localhost:8080", "[2001:db8::1]:8080", "192.168.1.99:8080", "example.com", "localhost.evil"} {
		r := httptest.NewRequest("GET", "/setup", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		local := host == "192.0.2.10:8080" || host == "localhost:8080" || host == "[2001:db8::1]:8080"
		if (w.Body.String() != "upstream") != local {
			t.Errorf("host %s: local=%v, status=%d", host, local, w.Code)
		}
	}
}

// ONB-01: every setup download works in both modes, on HTTP and HTTPS.
func TestSetupDownloadsBothModes(t *testing.T) {
	for _, transparent := range []bool{false, true} {
		env := startTransparentHTTPTestEnv(t)
		env.proxy.transparent = transparent
		// The mode is set by startup; exercising the HTTPS portal is important too.
		for _, https := range []bool{false, true} {
			var h http.Handler = &setupHandler{proxy: env.proxy, caCert: env.proxy.certs.CACert, caCertPEM: env.proxy.caCertPEM, httpOrigin: env.proxy.httpOrigin, portalOrigin: env.proxy.portalOrigin}
			if transparent {
				h = &transparentHTTPHandler{proxy: env.proxy, trustTracker: env.trustTracker, portalHost: "proxy.local"}
			}
			if https {
				h = &portalHandler{proxy: env.proxy}
			}
			for _, path := range []string{"/setup", "/ca.crt", "/ublproxy.mobileconfig", "/qr.png"} {
				r := httptest.NewRequest("GET", path, nil)
				r.Host = "proxy.local:8080"
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 200 {
					t.Errorf("transparent=%v https=%v %s status=%d", transparent, https, path, w.Code)
					continue
				}
				if path == "/qr.png" {
					if _, err := png.Decode(bytes.NewReader(w.Body.Bytes())); err != nil {
						t.Error(err)
					}
				}
				if path == "/ca.crt" && !bytes.Equal(w.Body.Bytes(), env.proxy.caCertPEM) {
					t.Error("wrong certificate")
				}
				if path == "/ublproxy.mobileconfig" {
					decoder := xml.NewDecoder(bytes.NewReader(w.Body.Bytes()))
					for {
						_, err := decoder.Token()
						if err == io.EOF {
							break
						}
						if err != nil {
							t.Fatal(err)
						}
					}
					hasPAC := strings.Contains(w.Body.String(), "ProxyPACURL")
					if hasPAC == transparent {
						t.Errorf("transparent=%v https=%v profile PAC=%v", transparent, https, hasPAC)
					}
					if !strings.Contains(w.Body.String(), "com.apple.security.root") {
						t.Error("missing CA payload")
					}
				}
				if path == "/setup" && transparent && strings.Contains(w.Body.String(), "This profile installs the CA certificate <strong>and</strong>") {
					t.Error("transparent profile promises proxy settings")
				}
			}
		}
	}
}
