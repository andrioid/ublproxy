package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/store"
)

// RULE-01: a rule saved with a site applies only on that site, including
// rules stored before the site was enforced.
func TestUserRuleDomainLimitsRule(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cred := "cred-1"
	if err := db.SaveCredential(cred, []byte("pk")); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{
		{"##.scoped-ad", "example.com"},
		{"||ads.example.net^", "example.com"},
		{"##.global-ad", ""},
		{"@@||bank.example^", "bank.example"},
		{"@@||bank2.example/", "bank2.example"},
		{"@@||bank3.example^", "https://bank3.example"},
		{"@@https://bank4.example/", "bank4.example"},
		{"@@bank5.example", "bank5.example"},
	} {
		if _, err := db.CreateRule(cred, r[0], r[1]); err != nil {
			t.Fatal(err)
		}
	}
	rs, _ := (&proxyHandler{store: db}).loadUserRules(cred)

	if css := rs.ElementHidingForDomain("example.com").CSS; !strings.Contains(css, ".scoped-ad") || !strings.Contains(css, ".global-ad") {
		t.Errorf("example.com CSS = %q, want both rules", css)
	}
	if eh := rs.ElementHidingForDomain("other.com"); eh != nil && strings.Contains(eh.CSS, ".scoped-ad") {
		t.Errorf("other.com CSS = %q, want no .scoped-ad", eh.CSS)
	}
	// A passthrough rule stored with a site keeps exempting the whole host.
	for _, host := range []string{"bank.example", "bank2.example", "bank3.example", "bank4.example", "bank5.example"} {
		if !rs.MatchesExceptionHost(host) {
			t.Errorf("stored passthrough rule for %s no longer exempts its host", host)
		}
	}
	url := "https://ads.example.net/a.js"
	if !rs.ShouldBlockRequest(url, blocklist.MatchContext{PageDomain: "example.com", ResourceType: blocklist.ResourceScript}) {
		t.Error("scoped network rule doesn't block on example.com")
	}
	if rs.ShouldBlockRequest(url, blocklist.MatchContext{PageDomain: "other.com", ResourceType: blocklist.ResourceScript}) {
		t.Error("scoped network rule blocks on other.com")
	}
}

func TestAPIRejectsConflictingRuleDomain(t *testing.T) {
	api := testAPI(t)
	token := registerAndGetToken(t, api)
	for _, tc := range []struct {
		rule, domain string
		want         int
	}{
		{"##.ad", "example.com", http.StatusCreated},
		{"example.com##.ad", "example.com", http.StatusCreated},
		{"other.com##.ad", "example.com", http.StatusBadRequest},
		{"##.ad", "example.com,other.com", http.StatusBadRequest},
		{"@@||bank.com^", "bank.com", http.StatusBadRequest},
		{"@@||cdn.net/lib.js", "example.com", http.StatusBadRequest},
		{"example.com#@#.ad", "example.com", http.StatusCreated},
	} {
		rec := doRequest(t, api, "POST", "/api/rules", map[string]string{"rule": tc.rule, "domain": tc.domain}, token)
		if rec.Code != tc.want {
			t.Errorf("%q on %q: status %d, want %d: %s", tc.rule, tc.domain, rec.Code, tc.want, rec.Body.String())
		}
	}
}
