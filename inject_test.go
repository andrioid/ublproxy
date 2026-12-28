package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
)

func TestNoScriptInjectionWithoutSession(t *testing.T) {
	sm := newSessionMap()

	p := &proxyHandler{
		sessions:     sm,
		portalOrigin: "https://127.0.0.1:8443",
	}

	htmlBody := `<html><body><p>Hello</p></body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	// No rules and no session -> no modification
	_, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if stats.Modified {
		t.Error("should not modify HTML when there's no session and no rules")
	}
}

// SEC-09: a signed-in user's pages get their rules applied and nothing else.
func TestElementHidingForSignedInUser(t *testing.T) {
	sm := newSessionMap()
	sm.Set("127.0.0.1", sessionEntry{Token: "rules-token", CredentialID: "cred-1"})

	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad-banner")

	p := &proxyHandler{
		sessions:     sm,
		portalOrigin: "https://127.0.0.1:8443",
	}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head></head><body><div class="ad-banner">Ad</div><p>Content</p></body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}

	body := string(modified)

	if !strings.Contains(body, "<style>") {
		t.Error("should contain CSS injection")
	}
	if !strings.Contains(body, ".ad-banner") {
		t.Error("CSS should contain the selector")
	}
	if !strings.Contains(body, "display: none !important") {
		t.Error("CSS should use display:none")
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "rules-token") || strings.Contains(body, "127.0.0.1:8443") {
		t.Error("signed-in pages must not get a script, token or portal address")
	}
	// Content element should NOT be stripped from DOM (CSS-only hiding)
	if !strings.Contains(body, `class="ad-banner"`) {
		t.Error("content element should remain in DOM (hidden by CSS, not stripped)")
	}
}

func TestSessionMap(t *testing.T) {
	sm := newSessionMap()

	// Get from empty map
	if got := sm.Get("1.2.3.4"); got != nil {
		t.Errorf("Get empty = %v, want nil", got)
	}

	// Set and get
	sm.Set("1.2.3.4", sessionEntry{Token: "token-a", CredentialID: "cred-1"})
	if got := sm.Get("1.2.3.4"); got == nil || got.Token != "token-a" || got.CredentialID != "cred-1" {
		t.Errorf("Get = %v, want token-a/cred-1", got)
	}

	// Overwrite
	sm.Set("1.2.3.4", sessionEntry{Token: "token-b", CredentialID: "cred-2"})
	if got := sm.Get("1.2.3.4"); got == nil || got.Token != "token-b" || got.CredentialID != "cred-2" {
		t.Errorf("Get after overwrite = %v, want token-b/cred-2", got)
	}

	// Different IP
	if got := sm.Get("5.6.7.8"); got != nil {
		t.Errorf("Get different IP = %v, want nil", got)
	}

	// Delete
	sm.Delete("1.2.3.4")
	if got := sm.Get("1.2.3.4"); got != nil {
		t.Errorf("Get after delete = %v, want nil", got)
	}
}

func TestElementHidingStatsCountsSelectors(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad-banner")
	rs.AddLine("##.tracking-pixel")
	rs.AddLine("##.sponsored")

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	// HTML contains all three classes so all selectors match
	htmlBody := `<html><head></head><body>` +
		`<div class="ad-banner">Ad</div>` +
		`<img class="tracking-pixel">` +
		`<div class="sponsored">Promo</div>` +
		`</body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	_, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}
	if stats.Hidden != 3 {
		t.Errorf("Hidden = %d, want 3", stats.Hidden)
	}
	if stats.Stripped != 0 {
		t.Errorf("Stripped = %d, want 0", stats.Stripped)
	}
}

func TestElementHidingStatsCountsStripped(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("||ads.example.com^")
	rs.AddLine("||tracker.example.com^")

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head>` +
		`<script src="https://ads.example.com/serve.js"></script>` +
		`</head><body>` +
		`<iframe src="https://tracker.example.com/frame"></iframe>` +
		`<p>Content</p>` +
		`</body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	_, stats := p.applyElementHiding(resp, "page.example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}
	if stats.Stripped != 2 {
		t.Errorf("Stripped = %d, want 2", stats.Stripped)
	}
}

func TestElementHidingStatsCombined(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad-banner")
	rs.AddLine("||ads.example.com^")

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head>` +
		`<script src="https://ads.example.com/serve.js"></script>` +
		`</head><body>` +
		`<div class="ad-banner">Ad</div>` +
		`<p>Content</p>` +
		`</body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	_, stats := p.applyElementHiding(resp, "page.example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}
	if stats.Hidden != 1 {
		t.Errorf("Hidden = %d, want 1", stats.Hidden)
	}
	if stats.Stripped != 1 {
		t.Errorf("Stripped = %d, want 1", stats.Stripped)
	}
}

func TestElementHidingStatsNoModification(t *testing.T) {
	p := &proxyHandler{sessions: newSessionMap()}

	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
	}

	_, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if stats.Modified {
		t.Error("should not modify non-HTML response")
	}
	if stats.Hidden != 0 || stats.Stripped != 0 {
		t.Errorf("stats should be zero for unmodified response, got hidden=%d stripped=%d", stats.Hidden, stats.Stripped)
	}
}

func TestElementHidingFiltersUnmatchedSelectors(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("##.ad-banner")      // matches
	rs.AddLine("##.tracking-pixel") // no match — class not in HTML
	rs.AddLine("##.sponsored")      // no match
	rs.AddLine("##.augl")           // matches
	rs.AddLine("###slot-668")       // matches
	rs.AddLine("##.nonexistent")    // no match

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head></head><body>` +
		`<div class="ad-banner">Ad</div>` +
		`<aside class="augl" id="slot-668">Augl</aside>` +
		`<p>Content</p>` +
		`</body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}
	// Only 3 selectors match the HTML (ad-banner, augl, #slot-668)
	if stats.Hidden != 3 {
		t.Errorf("Hidden = %d, want 3", stats.Hidden)
	}

	body := string(modified)
	// Matching selectors should be in the CSS
	if !strings.Contains(body, ".ad-banner") {
		t.Error("CSS should contain .ad-banner")
	}
	if !strings.Contains(body, ".augl") {
		t.Error("CSS should contain .augl")
	}
	if !strings.Contains(body, "#slot-668") {
		t.Error("CSS should contain #slot-668")
	}
	// Non-matching selectors should NOT be in the CSS
	if strings.Contains(body, ".tracking-pixel") {
		t.Error("CSS should NOT contain .tracking-pixel (not in HTML)")
	}
	if strings.Contains(body, ".sponsored") {
		t.Error("CSS should NOT contain .sponsored (not in HTML)")
	}
	if strings.Contains(body, ".nonexistent") {
		t.Error("CSS should NOT contain .nonexistent (not in HTML)")
	}
}

func TestScriptletInjection(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("example.com##+js(nowebrtc)")
	rs.AddLine("example.com##+js(set-constant, ads.enabled, true)")

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head><title>Test</title></head><body><p>Content</p></body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification for scriptlet injection")
	}

	body := string(modified)

	// Both scriptlets should be injected as <script> tags
	if !strings.Contains(body, "RTCPeerConnection") {
		t.Error("should contain nowebrtc scriptlet (RTCPeerConnection)")
	}
	if !strings.Contains(body, "ads.enabled") {
		t.Error("should contain set-constant scriptlet for ads.enabled")
	}

	// Scriptlets should be injected before </head> for earliest execution
	headCloseIdx := strings.Index(body, "</head>")
	if headCloseIdx < 0 {
		t.Fatal("should still have </head> tag")
	}
	rtcIdx := strings.Index(body, "RTCPeerConnection")
	if rtcIdx > headCloseIdx {
		t.Error("scriptlets should be injected before </head>")
	}
}

func TestScriptletInjectionNoMatchingDomain(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("other.com##+js(nowebrtc)")

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head></head><body><p>Content</p></body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	// No scriptlets match example.com, and no CSS rules either
	_, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if stats.Modified {
		t.Error("should not modify when no scriptlets or rules match the domain")
	}
}

func TestScriptletInjectionSanitizesScriptClose(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("example.com##+js(set-constant, x, </ScRiPt>)")
	user := blocklist.NewRuleSet()
	user.AddLine("example.com##+js(set-constant, y, <!--)")
	sm := newSessionMap()
	sm.Set("127.0.0.1", sessionEntry{CredentialID: "cred-1"})
	p := &proxyHandler{sessions: sm}
	p.baselineRules.Store(rs)
	p.userRules.Store("cred-1", user)
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}},
		Body: io.NopCloser(strings.NewReader("<html><head></head><body></body></html>"))}
	modified, _ := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	body := string(modified)
	if strings.Count(strings.ToLower(body), "</script") != 1 || strings.Contains(body, "<!--") ||
		!strings.Contains(body, "\\x3C/ScRiPt>") || !strings.Contains(body, "\\x3C!--") {
		t.Error("expected one intact script with escaped baseline and user arguments")
	}
}

func TestScriptletInjectionWithCSSRules(t *testing.T) {
	rs := blocklist.NewRuleSet()
	rs.AddLine("example.com##+js(nowebrtc)")
	rs.AddLine("##.ad-banner")

	p := &proxyHandler{sessions: newSessionMap()}
	p.baselineRules.Store(rs)

	htmlBody := `<html><head></head><body><div class="ad-banner">Ad</div><p>Content</p></body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification")
	}

	body := string(modified)

	// Both CSS and scriptlet should be present
	if !strings.Contains(body, "<style>") {
		t.Error("should contain CSS style tag")
	}
	if !strings.Contains(body, ".ad-banner") {
		t.Error("should contain CSS selector")
	}
	if !strings.Contains(body, "RTCPeerConnection") {
		t.Error("should contain scriptlet injection")
	}
}

func TestScriptletInjectionFromUserRules(t *testing.T) {
	// User rules should also provide scriptlets
	userRS := blocklist.NewRuleSet()
	userRS.AddLine("example.com##+js(nowebrtc)")

	sm := newSessionMap()
	sm.Set("127.0.0.1", sessionEntry{Token: "tok", CredentialID: "cred-1"})

	p := &proxyHandler{
		sessions:     sm,
		portalOrigin: "https://127.0.0.1:8443",
	}
	p.userRules.Store("cred-1", userRS)

	htmlBody := `<html><head></head><body><p>Content</p></body></html>`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       io.NopCloser(strings.NewReader(htmlBody)),
	}

	modified, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	if !stats.Modified {
		t.Fatal("expected modification from user scriptlets")
	}

	body := string(modified)
	if !strings.Contains(body, "RTCPeerConnection") {
		t.Error("should contain scriptlet from user rules")
	}
}
