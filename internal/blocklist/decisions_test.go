package blocklist

import (
	"net/http"
	"testing"
)

// ADM-05: host decisions return the actual matching entry, including parent domains.
func TestHostBlockingRuleText(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("0.0.0.0 example.com")
	rs.AddLine("||ads.example.com^")
	for _, tc := range []struct{ host, want string }{{"SUB.EXAMPLE.COM", "||example.com^"}, {"deep.ads.example.com", "||ads.example.com^"}, {"other.com", ""}} {
		rule, blocked := rs.MatchHostBlockingRule(tc.host)
		if rule != tc.want || blocked != (tc.want != "") {
			t.Errorf("%s: (%q,%v) want %q", tc.host, rule, blocked, tc.want)
		}
	}
	var absent *RuleSet
	if rule, blocked := absent.MatchHostBlockingRule("example.com"); blocked || rule != "" {
		t.Fatal("nil rules blocked")
	}
}

// ADM-05, RULE-04: header reporting preserves the original filter and its context.
func TestHeaderBlockingRuleText(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("||example.com^$script,header=x-ad:yes")
	headers := http.Header{"X-Ad": {"yes"}}
	ctx := MatchContext{ResourceType: ResourceScript}
	if rule, ok := rs.MatchHeaderBlockingRule("https://example.com/ad.js", ctx, headers); !ok || rule != "||example.com^$script,header=x-ad:yes" {
		t.Fatalf("rule=%q blocked=%v", rule, ok)
	}
	rs.AddLine("@@||example.com^$image,header")
	if !rs.ShouldBlockByHeader("https://example.com/ad.js", ctx, headers) {
		t.Error("nonmatching exception suppressed block")
	}
	rs.AddLine("@@||example.com^$script,header")
	if rule, ok := rs.MatchHeaderBlockingRule("https://example.com/ad.js", ctx, headers); ok || rule != "" {
		t.Fatalf("excepted rule=%q blocked=%v", rule, ok)
	}
	var absent *RuleSet
	if rule, ok := absent.MatchHeaderBlockingRule("https://example.com/", ctx, headers); ok || rule != "" {
		t.Fatal("nil rules blocked")
	}
}

// RULE-04: personal scriptlet exceptions retain domain and name scoping.
func TestLayeredScriptletExceptions(t *testing.T) {
	baseline := NewRuleSet()
	baseline.AddLine("##+js(nowebrtc)")
	baseline.AddLine("##+js(set-constant, foo, true)")
	personal := NewRuleSet()
	personal.AddLine("example.com,~excluded.example.com#@#+js(nowebrtc)")
	for _, tc := range []struct {
		host  string
		count int
	}{{"EXAMPLE.COM", 1}, {"sub.example.com", 1}, {"other.com", 2}, {"excluded.example.com", 2}} {
		got := baseline.ScriptletsForDomainWithExceptions(tc.host, personal)
		if len(got) != tc.count {
			t.Errorf("%s got %d scriptlets want %d", tc.host, len(got), tc.count)
		}
		if tc.count == 1 && got[0].Name != "set-constant" {
			t.Errorf("unrelated scriptlet suppressed: %+v", got)
		}
	}
	if len(baseline.ScriptletsForDomain("example.com")) != 2 {
		t.Error("shared baseline mutated")
	}
}
