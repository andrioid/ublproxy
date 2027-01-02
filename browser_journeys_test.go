package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func browserModes(t *testing.T, run func(*testing.T, string)) {
	if os.Getenv("BROWSER_JOURNEYS") != "1" {
		t.Skip("requires Node and Chromium")
	}
	for _, mode := range []string{"direct", "proxy", "filtered"} {
		t.Run(mode, func(t *testing.T) {
			run(t, mode)
		})
	}
}

func runBrowserJourney(t *testing.T, journey, mode string, sites http.Handler, hosts []string, filters ...string) {
	t.Helper()
	var address string
	// Chromium bypasses its HTTP cache for certificate errors accepted via
	// Playwright. Exempt only the public keys served by these local fixtures.
	var pins []string
	addPin := func(cert *x509.Certificate) {
		digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		pins = append(pins, base64.StdEncoding.EncodeToString(digest[:]))
	}
	if mode == "direct" {
		server := httptest.NewTLSServer(sites)
		t.Cleanup(server.Close)
		address = server.Listener.Addr().String()
		addPin(server.Certificate())
	} else {
		if mode != "filtered" {
			filters = nil
		}
		env := startInterceptedEnv(t, "connect", true, sites, decisionRules(filters...))
		address = env.address
		for _, host := range hosts {
			leaf, err := env.proxy.certs.GetCert(host)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(leaf.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			addPin(cert)
		}
	}
	cmd := exec.Command("node", "scripts/browser-journeys.mjs", journey, mode, address, strings.Join(pins, ","))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}
