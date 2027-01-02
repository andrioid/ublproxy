package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

func runBrowserJourney(t *testing.T, journey, mode string, sites http.Handler, filters ...string) {
	t.Helper()
	var address string
	if mode == "direct" {
		server := httptest.NewTLSServer(sites)
		t.Cleanup(server.Close)
		address = server.Listener.Addr().String()
	} else {
		if mode != "filtered" {
			filters = nil
		}
		address = startInterceptedEnv(t, "connect", true, sites, decisionRules(filters...)).address
	}
	cmd := exec.Command("node", "scripts/browser-journeys.mjs", journey, mode, address)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}
