package blocklist

import (
	"errors"
	"testing"
)

// RULE-01: a rule saved with a site applies only on that site.
func TestScopeRuleToDomain(t *testing.T) {
	for _, tc := range []struct{ rule, domain, want string }{
		{"##.ad", "example.com", "example.com##.ad"},
		{"#@#.ad", "example.com", "example.com#@#.ad"},
		{"##+js(nowebrtc)", "example.com", "example.com##+js(nowebrtc)"},
		{"example.com##.ad", "example.com", "example.com##.ad"},
		{"example.com##.ad", "EXAMPLE.com.", "example.com##.ad"},
		{"||ads.net^", "example.com", "||ads.net^$domain=example.com"},
		{"||ads.net^$script", "example.com", "||ads.net^$script,domain=example.com"},
		{"@@||cdn.net/lib.js", "example.com", "@@||cdn.net/lib.js$domain=example.com"},
		{"/ads$/", "example.com", "/ads$/$domain=example.com"},
		{"||ads.net^$domain=example.com", "example.com", "||ads.net^$domain=example.com"},
		{"##.ad", "", "##.ad"},
		{"||ads.net^", "", "||ads.net^"},
	} {
		got, err := ScopeRule(tc.rule, tc.domain)
		if err != nil || got != tc.want {
			t.Errorf("ScopeRule(%q, %q) = %q, %v; want %q", tc.rule, tc.domain, got, err, tc.want)
		}
	}
}

// A site that conflicts with the rule's own, or isn't a hostname, is refused
// rather than silently dropped.
func TestScopeRuleRefuses(t *testing.T) {
	for _, tc := range []struct{ rule, domain string }{
		{"other.com##.ad", "example.com"},
		{"||ads.net^$domain=other.com", "example.com"},
		{"||ads.net^$from=other.com", "example.com"},
		{"0.0.0.0 ads.net", "example.com"},
		{"##.ad", "example.com,other.com"},
		{"##.ad", "example.com##.x"},
		{"##.ad", "~example.com"},
		{"##.ad", "exa mple.com"},
		{"##.ad", "example.com$"},
		{"##.ad", "a..b"},
		{"||ads.net^$script, domain=other.com", "example.com"},
		{"||ads.net^$domain=example.com,from=other.com", "example.com"},
	} {
		if got, err := ScopeRule(tc.rule, tc.domain); err == nil {
			t.Errorf("ScopeRule(%q, %q) = %q, want an error", tc.rule, tc.domain, got)
		}
	}
}

// RULE-06: a passthrough rule (@@||host^) exempts a whole host from
// decryption. Adding $domain= would quietly turn that off, so it's refused
// with ErrPassthroughScope and callers keep the rule as it is.
func TestScopeRuleKeepsPassthrough(t *testing.T) {
	for _, tc := range []struct{ rule, domain string }{
		{"@@||bank.com^", "bank.com"},
		{"@@||bank.com", "bank.com"},
		{"@@||bank.com^$script", "bank.com"},
		{"@@||bank.com/", "bank.com"},
		{"@@|https://bank.com/", "bank.com"},
		// Checked before the site, so a bad stored site can't drop it.
		{"@@||bank.com^", "https://bank.com"},
	} {
		rule := tc.rule
		got, err := ScopeRule(rule, tc.domain)
		if !errors.Is(err, ErrPassthroughScope) {
			t.Errorf("ScopeRule(%q) = %q, %v; want ErrPassthroughScope", rule, got, err)
		}
	}
}
