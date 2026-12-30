package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Generate safe screenshots from actual API response types and handlers. This
// opt-in artifact writer never fetches real lists or uses genuine credentials.
func TestNetworkReviewFixtures(t *testing.T) {
	output := os.Getenv("NETWORK_REVIEW_FIXTURES")
	if output == "" {
		t.Skip("fixture export requested only by browser review")
	}
	if !strings.HasPrefix(filepath.ToSlash(output), "tmp/") || strings.Contains(output, "..") {
		t.Fatal("fixture output must stay under tmp/")
	}
	if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
		t.Fatal(err)
	}
	a, admin, _ := networkTestAPI(t)
	call := func(method, path string, body any, status int) json.RawMessage {
		r := doRequest(t, a, method, path, body, admin)
		if r.Code != status {
			t.Fatalf("fixture %s %s=%d %s", method, path, r.Code, r.Body.String())
		}
		return append(json.RawMessage(nil), r.Body.Bytes()...)
	}
	call("POST", "/api/network/rules", map[string]any{"revision": 0, "rule": "||ads.example.test^"}, 201)
	call("POST", "/api/network/rules", map[string]any{"revision": 1, "rule": "@@||bank.example.test^", "enabled": false}, 201)
	call("POST", "/api/network/subscriptions", map[string]any{"revision": 2, "url": "https://easylist.to/easylist/easyprivacy.txt", "name": "EasyPrivacy"}, 201)
	call("POST", "/api/network/subscriptions", map[string]any{"revision": 3, "url": "https://easylist.to/easylist/fanboy-social.txt", "name": "Fanboy Social", "enabled": false}, 201)
	p := newTestProxyHandler()
	p.store = a.store
	a.network = p
	a.activityLog = NewActivityLog(20)
	p.activityLog = a.activityLog
	p.allowedHosts = NewAllowedHostLog(200)
	a.allowedHosts = p.allowedHosts
	source := filepath.ToSlash(filepath.Join(filepath.Dir(output), "fixture.rules"))
	if err := os.WriteFile(source, []byte("0.0.0.0 ads.example.test # synthetic fixture\n||obsolete-ad.example.test^\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p.blocklistSources = []string{source}
	p.networkClient = &http.Client{Transport: networkTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("||tracker.example.test^"))}, nil
	})}
	p.reloadBaseline()
	call("POST", "/api/network/exclusions", map[string]any{"revision": 4, "source": source, "rule": "||obsolete-ad.example.test^"}, 200)
	p.networkBuilds.Wait()
	if err := os.WriteFile(source, []byte("0.0.0.0 ads.example.test # synthetic fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	call("PATCH", "/api/network/onboarding", map[string]any{"revision": 5, "onboarding": "complete"}, 200)
	p.networkBuilds.Wait()
	p.reloadBaseline()
	p.logActivity(ActivityBlocked, "ads.example.test", "https://ads.example.test/assets/banner.js?campaign=synthetic", networkDecision(p.getBaselineRules(), "||ads.example.test^"), "192.0.2.10", "synthetic-fixture")
	p.allowedHosts.Add("docs.example.test")
	p.allowedHosts.Add("news.example.test")
	p.allowedHosts.Add("docs.example.test")
	p.allowedHosts.Add("news.example.test")
	drafts := map[string]json.RawMessage{}
	for _, scope := range []string{"network", "personal"} {
		drafts[scope+"Allow"] = call("POST", "/api/network/draft", map[string]any{"entryId": 1, "scope": scope, "action": "allow"}, 200)
	}
	drafts["networkDisable"] = call("POST", "/api/network/draft", map[string]any{"entryId": 1, "scope": "network", "action": "disable", "source": source, "text": "0.0.0.0 ads.example.test # synthetic fixture"}, 200)
	drafts["allowedHostBlock"] = call("POST", "/api/network/draft", map[string]any{"feed": "allowed-hosts", "entryId": p.allowedHosts.Recent()[0].ID, "scope": "network", "action": "block"}, 200)
	broad := call("POST", "/api/network/rules", map[string]any{"revision": 6, "rule": "*"}, 422)
	cosmeticBroad := call("POST", "/api/network/rules", map[string]any{"revision": 6, "rule": "##body"}, 422)
	result := map[string]any{"state": call("GET", "/api/network", nil, 200), "history": call("GET", "/api/network/history", nil, 200), "stats": call("GET", "/api/activity/stats", nil, 200), "entries": a.activityLog.Recent(20), "allowedHosts": a.allowedHosts.Recent(), "drafts": drafts, "broad": broad, "cosmeticBroad": cosmeticBroad, "source": source}
	first, token, _ := networkTestAPI(t)
	first.network = newTestProxyHandler()
	first.network.store = first.store
	first.network.reloadBaseline()
	response := doRequest(t, first, "GET", "/api/network", nil, token)
	result["firstRunState"] = json.RawMessage(response.Body.Bytes())
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, data, 0600); err != nil {
		t.Fatal(err)
	}
}
