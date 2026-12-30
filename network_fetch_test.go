package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// NET-07: portal subscriptions must not turn a public name or redirect into LAN access.
func TestNetworkSubscriptionPublicDestinations(t *testing.T) {
	for _, raw := range []string{"file:///etc/passwd", "http://user:pass@example.com/list", "http://127.0.0.1/list", "http://[::1]/list", "http://10.1.2.3/list", "http://100.64.1.1/list", "http://192.0.2.1/list", "http://[2001:db8::1]/list"} {
		if err := validateNetworkURL(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, raw := range []string{"https://easylist.to/easylist.txt", "http://8.8.8.8/list"} {
		if err := validateNetworkURL(raw); err != nil {
			t.Errorf("rejected %s: %v", raw, err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "http://127.0.0.1/private", 302) }))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	var dialed []string
	client := networkListClient(func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	resp, err := client.Get("http://lists.example/list")
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || len(dialed) != 1 || dialed[0] != "8.8.8.8:80" {
		t.Fatalf("redirect err=%v dialed=%v", err, dialed)
	}
	// Resolve at connection time; do not allow mixed public/private DNS answers.
	client = networkListClient(func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("10.0.0.1")}}, nil
	}, func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("private answer dialed")
		return nil, nil
	})
	resp, err = client.Get("http://lists.example/list")
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("mixed DNS answers accepted")
	}
}
