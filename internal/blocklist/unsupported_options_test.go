package blocklist

import "testing"

// REL-03: a blocking rule whose options ublproxy doesn't understand must be
// skipped. Ignoring just the option turns a narrow rule into a broad block:
// "$replace=" edits a script, "$popunder" only targets pop-unders, and
// "$inline-script" only inline scripts, but without them each rule blocks
// every request it matches.
func TestUnsupportedOptionsSkipBlockingRule(t *testing.T) {
	for _, tc := range []struct{ rule, url string }{
		{`||static.xx.fbcdn.net/rsrc.php/v*.js$script,replace=/return [a-zA-Z]\(JSON\.parse\([a-z]\)\)/return false/`, "https://static.xx.fbcdn.net/rsrc.php/v4/yw/r/NXLksk-L2mc.js"},
		{`||www.youtube.com/playlist?list=$xhr,1p,replace=/"adPlacements"/"no_ads"/`, "https://www.youtube.com/playlist?list=abc"},
		{`*$popunder,domain=example.com`, "https://cdn.example.net/app.js"},
		{`||example.com^$inline-script`, "https://example.com/"},
		{`||example.com^$somethingnew`, "https://example.com/"},
	} {
		rs := NewRuleSet()
		rs.AddLine(tc.rule)
		ctx := MatchContext{PageDomain: "example.com", ResourceType: ResourceScript}
		if rs.ShouldBlockRequest(tc.url, ctx) {
			t.Errorf("%s blocked %s", tc.rule, tc.url)
		}
		if rs.ParseErrors() != 1 {
			t.Errorf("%s: parse errors = %d, want 1 (skipped rules are reported)", tc.rule, rs.ParseErrors())
		}
	}
}

// Options ublproxy deliberately ignores keep the rule working.
func TestKnownIgnoredOptionsKeepBlocking(t *testing.T) {
	for _, tc := range []struct{ rule, url string }{
		{"||2mdn.net/videoplayback/$rewrite=abp-resource:blank-mp4,domain=example.com", "https://2mdn.net/videoplayback/x.mp4"},
		{"||ads.example.net^$script,third-party", "https://ads.example.net/a.js"},
	} {
		rs := NewRuleSet()
		rs.AddLine(tc.rule)
		ctx := MatchContext{PageDomain: "example.com", ResourceType: ResourceScript}
		if !rs.ShouldBlockRequest(tc.url, ctx) {
			t.Errorf("%s no longer blocks %s", tc.rule, tc.url)
		}
	}
}

// An exception with an unknown option still applies: being broader than
// intended only means blocking less, never breaking a page.
func TestUnsupportedOptionsKeepExceptions(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("||ads.example.net^")
	rs.AddLine("@@||ads.example.net/ok.js$somethingnew")
	ctx := MatchContext{PageDomain: "example.com", ResourceType: ResourceScript}
	if rs.ShouldBlockRequest("https://ads.example.net/ok.js", ctx) && !rs.MatchesException("https://ads.example.net/ok.js", ctx) {
		t.Error("exception with an unknown option was dropped")
	}
}

// A "$" inside a regex is an end anchor, not the start of options, so it
// must not make the rule look like it has an unknown option.
func TestRegexDollarIsNotAnOption(t *testing.T) {
	cases := []struct {
		rule, url string
	}{
		{`/ads$/`, "https://example.com/ads"},
		{`/ads$/$script`, "https://example.com/ads"},
		{`/\/ad[0-9]$/`, "https://example.com/ad1"},
		{`/banner/$script`, "https://example.com/banner/x.js"},
		{`/ads/banner$script`, "https://example.com/ads/banner.js"},
		{`/foo\/$/`, "https://example.com/foo/"},
		{`/a[/$]b/`, "https://example.com/a$b"},
		{`/a/b/$script`, "https://example.com/a/b/c.js"},
		{`/foo/bar$/`, "https://example.com/foo/bar"},
		{`/foo/bar$/$script`, "https://example.com/foo/bar"},
	}
	for _, c := range cases {
		rs := NewRuleSet()
		rs.AddLine(c.rule)
		if rs.ParseErrors() != 0 {
			t.Errorf("%s: ParseErrors() = %d, want 0", c.rule, rs.ParseErrors())
		}
		if !rs.ShouldBlockRequest(c.url, MatchContext{ResourceType: ResourceScript}) {
			t.Errorf("%s: should block %s", c.rule, c.url)
		}
	}
}

// The options of a regex rule start after its closing slash, even when an
// option value has its own "/$".
func TestRegexOptionValueWithSlashDollar(t *testing.T) {
	for _, rule := range []string{`/foo/$removeparam=/^utm\/$/`, `/foo/bar/$removeparam=/^utm\/$/`} {
		r, err := Compile(rule)
		if err != nil {
			t.Fatalf("%s: %v", rule, err)
		}
		if r.options.Unsupported != "" || r.options.RemoveParam == "" {
			t.Errorf("%s: options = %+v, want a removeparam and nothing unsupported", rule, r.options)
		}
	}
}

// A regex rule with an unknown option is still skipped, even when the
// option value ends in "/".
func TestRegexUnsupportedOptionSkipped(t *testing.T) {
	for _, rule := range []string{`/ads/$popunder`, `/foo/bar/$replace=/a/b/`} {
		r, err := Compile(rule)
		if err != nil {
			continue
		}
		if r.options.Unsupported == "" {
			t.Errorf("%s: unknown option not detected", rule)
		}
	}
}
