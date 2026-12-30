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
