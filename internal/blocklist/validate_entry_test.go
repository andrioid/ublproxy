package blocklist

import (
	"strings"
	"testing"
)

// NET-10, REL-03: strict custom-entry validation does not alter tolerant lists.
func TestCustomEntryValidationAndBroadScope(t *testing.T) {
	for _, tc := range []struct {
		line  string
		broad bool
	}{
		{"*", true}, {"http", true}, {"^", true}, {"://", true}, {"/./", true}, {"|https://", true}, {"|ws://", true}, {"|wss://", true}, {"*$script", true},
		{"*$domain=example.com", false}, {"*$domain=co.uk", true}, {"*$domain=github.io", true}, {"*$domain=example.test", true}, {"*$domain=example.co.uk", false}, {"*$domain=foo.github.io", false}, {"*$domain=example.com|example.org", true}, {"*$domain=a.example.com|b.example.com", false}, {"*$domain=foo.github.io|bar.github.io", true}, {"*$to=example.com", false}, {"@@*", true}, {"||example.com^", false}, {"example.com##.ad", false}, {"example.com##+js(nowebrtc)", false}, {"||example.com^$badfilter", false},
	} {
		broad, err := ValidateEntry(tc.line)
		if err != nil || broad != tc.broad {
			t.Errorf("%s broad=%v err=%v", tc.line, broad, err)
		}
	}
	for _, line := range []string{"! comment", "[Adblock Plus 2.0]", "/(/", "||*", "0.0.0.0 localhost", "||example.com^$replace=x", "@@||example.com^$unknown-option", "||example.com^$popup", "example.com##+js(unknown)", strings.Repeat("a", 200000)} {
		if _, err := ValidateEntry(line); err == nil {
			t.Errorf("ineffective entry accepted: %.60s", line)
		}
	}
	r, err := Compile("||*")
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"http://example.com/a", "https://other.example/b"} {
		if r.Match(url) {
			t.Fatalf("domain wildcard semantics changed: %s", url)
		}
	}
	rs := NewRuleSet()
	if err := rs.LoadReader(strings.NewReader("||example.com^$replace=x\n||safe.example^")); err != nil {
		t.Fatal(err)
	}
	if rs.ShouldBlock("https://example.com/a") || !rs.ShouldBlock("https://safe.example/a") {
		t.Fatal("subscription parser semantics changed")
	}
}

// NET-10: spelling alone cannot identify protocol-wide or universal patterns.
func TestCustomEntryProtocolWidePatterns(t *testing.T) {
	for _, pattern := range []string{`/https?/`, `/^https?:\/\//`, `/.{0,}/`, `/(.*)/`, `/.?/`, ":", "*/*", "|h", ".", "*.*", "*.", ".*", `/^wss?:\/\//`, `/^https:\/\/[^/]+/`} {
		for _, prefix := range []string{"", "@@"} {
			line := prefix + pattern
			t.Run(line, func(t *testing.T) {
				broad, err := ValidateEntry(line)
				if err != nil || !broad {
					t.Fatalf("protocol-wide entry missed: broad=%v err=%v", broad, err)
				}
				for _, options := range []string{"$domain=example.com", "$to=example.org"} {
					broad, err = ValidateEntry(line + options)
					if err != nil || broad {
						t.Fatalf("effective single-site restriction lost: %s broad=%v err=%v", options, broad, err)
					}
				}
			})
		}
	}
	for _, pattern := range []string{".com", ".js", "||ads.example.com^", "banner.js", "/ads/", "/banner[0-9]+/", `/^https?:\/\/ads\.example\.com/`, "|https://example.com/"} {
		for _, prefix := range []string{"", "@@"} {
			broad, err := ValidateEntry(prefix + pattern)
			if err != nil || broad {
				t.Errorf("ordinary entry classified broad: %s%s broad=%v err=%v", prefix, pattern, broad, err)
			}
		}
	}
}

// NET-10: obvious whole-page hiding shares the one-effective-site exemption.
func TestCustomWholePageCosmeticConfirmation(t *testing.T) {
	for _, selector := range []string{"body", "body:style(display:none!important)", "html", "*", ":root", "html,body", "body *", "body > *", "body>*", "body   >   *", "html *", "html>*", ":root *", ":root > *", "* *", "*>*", "html > * > *", "* * *", ".ad, :root >*", " HTML ", ".ad, body", "body, .ad", "[data-label=',body,'], html"} {
		for _, sites := range []string{"", "~example.com", "example.com,example.org", "co.uk", "example.test"} {
			line := sites + "##" + selector
			broad, err := ValidateEntry(line)
			if err != nil || !broad {
				t.Errorf("whole-page hiding missed: %s broad=%v err=%v", line, broad, err)
			}
		}
		for _, site := range []string{"example.com", "a.example.com,b.example.com", "foo.github.io"} {
			if broad, err := ValidateEntry(site + "##" + selector); err != nil || broad {
				t.Errorf("single-site exemption lost: %s##%s broad=%v err=%v", site, selector, broad, err)
			}
		}
	}
	for _, line := range []string{"##div", "##*:not(.x)", "##.ad", "##body .ad", "##body > .ad", "##body > .advert", "##body.ad", "##html[data-theme=dark] .ad", "##[data-label=',body,']", "##:is(.ad, .banner)", "##:is(html,body)", "##body :is(*)", "##html:not(.x) > *", "##body > *:not(.x)", "##* > .ad", "example.com#@#body", "##+js(nowebrtc)"} {
		if broad, err := ValidateEntry(line); err != nil || broad {
			t.Errorf("ordinary cosmetic entry changed: %s broad=%v err=%v", line, broad, err)
		}
	}
}
