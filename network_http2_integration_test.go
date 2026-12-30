package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"ublproxy/internal/store"
)

// NET-01, NET-03, NET-08: both intercepted protocols use the shared HTTP
// handler, preserving source identity and personal precedence across live edits.
func TestNetworkHTTP2Integration(t *testing.T) {
	for _, mode := range []string{"connect", "transparent"} {
		for _, upstreamH2 := range []bool{false, true} {
			for _, downstreamH2 := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/upstreamH2=%t/downstreamH2=%t", mode, upstreamH2, downstreamH2), func(t *testing.T) {
					env := startInterceptedEnv(t, mode, upstreamH2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("X-Ad", "yes"); fmt.Fprint(w, r.Proto) }), nil)
					a, _, _ := networkTestAPI(t)
					p := env.proxy
					p.store = a.store
					p.sessions = newSessionMap()
					p.activityLog = NewActivityLog(20)
					source := "https://lists.example/network.txt"
					block := "||example.com/ads/banner.js$script"
					header := "||example.com/header.js$header=x-ad"
					if err := p.store.SetCachedBlocklist("network-public:"+source, []byte(block+"\n"+header+"\n")); err != nil {
						t.Fatal(err)
					}
					state, _ := p.store.NetworkState()
					state.Subscriptions = []store.NetworkSubscription{{ID: "source", URL: source, Enabled: true}}
					if err := p.store.SaveNetworkState("administrator", state.Revision, state, "subscription.create"); err != nil {
						t.Fatal(err)
					}
					p.reloadBaseline()
					get := interceptedRequest(t, env.dial(t, downstreamH2), downstreamH2)
					for _, path := range []string{"/ads/banner.js?campaign=synthetic", "/header.js"} {
						response, _ := readIntercepted(t, get, path)
						if response.StatusCode != 204 {
							t.Fatalf("%s status=%d", path, response.StatusCode)
						}
						entries := p.activityLog.Recent(1)
						if len(entries) != 1 || entries[0].Scope != "network" || len(entries[0].Sources) != 1 || entries[0].Sources[0].Source != source {
							t.Fatalf("provenance=%+v", entries)
						}
					}
					state, _ = p.store.NetworkState()
					state.Exclusions = []store.NetworkExclusion{{Source: source, Rule: block}}
					if err := p.store.SaveNetworkState("administrator", state.Revision, state, "entry.disable"); err != nil {
						t.Fatal(err)
					}
					p.reloadBaseline()
					response, body := readIntercepted(t, get, "/ads/banner.js?campaign=synthetic")
					wantProtocol := "HTTP/1.1"
					if upstreamH2 {
						wantProtocol = "HTTP/2.0"
					}
					if response.StatusCode != 200 || body != wantProtocol {
						t.Fatalf("same-connection exclusion status=%d body=%s", response.StatusCode, body)
					}
					response, _ = readIntercepted(t, get, "/header.js")
					if response.StatusCode != 204 {
						t.Fatal("exclusion suppressed independent header entry")
					}
					p.userRules.Store("owner", decisionRules("@@||example.com/ads/banner.js$script"))
					personal, _ := p.userRules.Load("owner")
					state, _ = p.store.NetworkState()
					state.Exclusions = nil
					if err := p.store.SaveNetworkState("administrator", state.Revision, state, "entry.enable"); err != nil {
						t.Fatal(err)
					}
					p.reloadBaseline()
					if got, _ := p.userRules.Load("owner"); got != personal {
						t.Fatal("network rebuild evicted personal snapshot")
					}
					p.sessions.Set("127.0.0.1", sessionEntry{CredentialID: "owner"})
					response, _ = readIntercepted(t, get, "/ads/banner.js")
					if response.StatusCode != 200 {
						t.Fatal("personal precedence changed")
					}
					p.sessions.Delete("127.0.0.1")
					response, _ = readIntercepted(t, get, "/ads/banner.js")
					if response.StatusCode != 204 {
						t.Fatal("personal exception leaked into guest filtering")
					}
					for _, host := range p.allowedHosts.Recent() {
						b, _ := json.Marshal(host)
						var fields map[string]any
						json.Unmarshal(b, &fields)
						if host.Host != "example.com" || len(fields) != 3 {
							t.Fatalf("intercepted allowed privacy=%s", b)
						}
					}
					if len(p.allowedHosts.Recent()) == 0 || p.activityLog.Stats()[ActivityAllowed] != 0 {
						t.Fatal("intercepted traffic did not use independent hostname collection")
					}

				})
			}
		}
	}
}
