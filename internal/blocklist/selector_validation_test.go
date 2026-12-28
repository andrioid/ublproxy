package blocklist

import (
	"slices"
	"testing"
)

// SEC-05: element-hiding selectors are joined into one stylesheet, so a
// selector must stay a selector. Anything that could end the rule, add
// declarations, swallow the selectors after it, or that browsers reject
// (uBlock's procedural operators) would invalidate or escape the group.

var validSelectors = []string{
	".ad",
	"#banner",
	"div[class^=\"ad-\"]",
	"a[href*=\"{x}\"]",
	"a[title='a;b/*c*/']",
	"[data-x='it\\'s']",
	".a:not(.b)",
	"div:has(> .ad)",
	"li:nth-child(2n+1)",
	"html > body > div:is(.a, .b)",
	".a > .b ~ .c + .d",
	"*",
	".ad::before",
	"::slotted(span)",
	".\\31 23",
	"div:where(.x):nth-last-of-type(2)",
	"a[href^=\"mailto:x@example.com\"]",
	".\\@sm\\:hidden",
	".a--b > .c",
}

var invalidSelectors = []string{
	"a{} body{background:red}",
	".a}",
	".a{",
	".a;",
	".a /* x",
	".a\\",
	"a[x=\"unterminated",
	"a[x",
	".a]",
	".a:not(.b",
	".a)",
	"@import url(x)",
	"<b>",
	".a\n.b",
	".a\x00",
	".ad:has-text(Sponsored)",
	".ad:style(color: red)",
	".ad:upward(2)",
	".ad:-abp-has(.x)",
	".ad:remove()",
	".a:matches-css(color: red)",
	"div:xpath(//a)",
	"^script:has-text(x)",
	".a:min-text-length(5)",
	"url(x\"){} body{background:rgb(1,2,3)} \")",
	".a url(x)",
	".a:not(url(x))",
	"div (x)",
	".ad:\\68 as-text(x)",
	".ad:has\\-text(x)",
	"--> @layer second",
	".a @media x",
	".a --> .b",
}

func TestElementHidingKeepsValidSelectors(t *testing.T) {
	for _, sel := range validSelectors {
		rs := NewRuleSet()
		rs.AddLine("##" + sel)
		eh := rs.ElementHidingForDomain("example.com")
		if eh == nil || !slices.Contains(eh.Selectors, sel) {
			t.Errorf("valid selector %q was dropped", sel)
		}
		if err := ValidateElementHidingRule("example.com##" + sel); err != nil {
			t.Errorf("valid selector %q rejected: %v", sel, err)
		}
	}
}

func TestElementHidingDropsInvalidSelectors(t *testing.T) {
	for _, sel := range invalidSelectors {
		rs := NewRuleSet()
		rs.AddLine("##" + sel)
		rs.AddLine("##.kept")
		eh := rs.ElementHidingForDomain("example.com")
		if eh == nil || !slices.Equal(eh.Selectors, []string{".kept"}) {
			t.Errorf("invalid selector %q was kept: %v", sel, eh)
		}
		if err := ValidateElementHidingRule("example.com##" + sel); err == nil {
			t.Errorf("invalid selector %q accepted", sel)
		}
	}
}

func TestValidateElementHidingRuleIgnoresOtherRules(t *testing.T) {
	for _, line := range []string{
		"||ads.example.com^",
		"@@||example.com^",
		"example.com##+js(set-constant, a, b)",
		"example.com#@#.ad",
		"/ads/*",
	} {
		if err := ValidateElementHidingRule(line); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
}
