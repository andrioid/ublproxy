package main

import (
	"net/http"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
)

func TestMatchContextParty(t *testing.T) {
	tests := []struct {
		name       string
		hdr        map[string]string
		wantParty  blocklist.Party
		wantDomain string
	}{
		{"no signals", nil, blocklist.PartyUnknown, ""},
		{"referer only", map[string]string{"Referer": "https://page.com/x"}, blocklist.PartyUnknown, "page.com"},
		{"origin fallback", map[string]string{"Origin": "https://app.com"}, blocklist.PartyUnknown, "app.com"},
		{"referer beats origin", map[string]string{"Referer": "https://page.com/x", "Origin": "https://app.com"}, blocklist.PartyUnknown, "page.com"},
		{"origin null ignored", map[string]string{"Origin": "null"}, blocklist.PartyUnknown, ""},
		{"same-origin", map[string]string{"Sec-Fetch-Site": "same-origin"}, blocklist.PartyFirst, ""},
		{"same-site", map[string]string{"Sec-Fetch-Site": "same-site"}, blocklist.PartyFirst, ""},
		{"none (user navigation)", map[string]string{"Sec-Fetch-Site": "none"}, blocklist.PartyFirst, ""},
		{"cross-site", map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "https://page.com/"}, blocklist.PartyThird, "page.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "http://cdn.example.com/lib", nil)
			for k, v := range tt.hdr {
				req.Header.Set(k, v)
			}
			ctx := matchContextFromRequest(req)
			if ctx.Party != tt.wantParty {
				t.Errorf("Party = %d, want %d", ctx.Party, tt.wantParty)
			}
			if ctx.PageDomain != tt.wantDomain {
				t.Errorf("PageDomain = %q, want %q", ctx.PageDomain, tt.wantDomain)
			}
		})
	}
}

// Src stripping must pass the element's resource type, otherwise
// type-restricted rules (now requiring positive evidence) stop stripping.
func TestStripBlockedResourcesUsesTagType(t *testing.T) {
	p := newProxyHandler(nil, nil)
	rs := blocklist.NewRuleSet()
	rs.AddLine("||ads.net^$script")
	rs.AddLine("||frames.net^$subdocument")
	p.baselineRules.Store(rs)

	sc := srcBlockContext{scheme: "https", host: "page.com", proxy: p}
	html := `<script src="https://ads.net/a.js"></script><iframe src="https://frames.net/f"></iframe><script src="https://frames.net/ok.js"></script>`
	out, n := stripBlockedResources([]byte(html), sc)
	if n != 2 {
		t.Fatalf("stripped %d elements, want 2; output: %s", n, out)
	}
	if !strings.Contains(string(out), "frames.net/ok.js\"></script>") {
		t.Errorf("$subdocument rule must not strip a script: %s", out)
	}
}
