package blocklist

import "testing"

func TestRemoveParamModifiers(t *testing.T) {
	const base = "https://shop.test/ads.js"
	const raw = base + "?ref=one&keep=a%2Bb&ref=two&flag&x=3"
	ctx := MatchContext{ResourceType: ResourceScript, PageDomain: "news.test", Method: "GET"}
	for _, tc := range []struct {
		name  string
		rules []string
		want  string
	}{
		{"global", []string{"$removeparam=ref"}, base + "?keep=a%2Bb&flag&x=3"},
		{"badfilter inside regex", []string{"$removeparam=/^(ref|badfilter)=/"}, base + "?keep=a%2Bb&flag&x=3"},
		{"scoped", []string{"$script,removeparam=ref,domain=news.test"}, base + "?keep=a%2Bb&flag&x=3"},
		{"type mismatch", []string{"$image,removeparam=ref"}, raw},
		{"named", []string{"*$removeparam=ref", "@@||shop.test^$removeparam=ref", "*$removeparam=x"}, base + "?ref=one&keep=a%2Bb&ref=two&flag"},
		{"blanket first", []string{"@@||shop.test^$removeparam", "*$removeparam=ref", "*$removeparam=x"}, raw},
		{"global exception", []string{"||shop.test^$removeparam", "@@$removeparam"}, raw},
		{"scope mismatch", []string{"@@||other.test^$removeparam", "@@$image,removeparam", "@@$domain=other.test,removeparam", "*$removeparam"}, base},
		{"identical regex", []string{"*$removeparam=/^ref/", "@@$removeparam=/^ref/"}, raw},
		{"distinct modifier", []string{"*$removeparam=/^ref/", "@@$removeparam=ref"}, base + "?keep=a%2Bb&flag&x=3"},
		{"important", []string{"$removeparam=ref,important", "@@$removeparam", "$removeparam=x"}, base + "?keep=a%2Bb&flag&x=3"},
		{"important named", []string{"$removeparam=ref,important", "@@$removeparam=ref"}, base + "?keep=a%2Bb&flag&x=3"},
		{"regex character class", []string{"$removeparam=/^ref=[^/,]+$/"}, base + "?keep=a%2Bb&flag&x=3"},
		{"spaced regex", []string{"$script, removeparam=/^ref=one$/"}, base + "?keep=a%2Bb&ref=two&flag&x=3"},
		{"spaced disabled", []string{"$script, removeparam=ref", "$script, removeparam=ref,badfilter"}, raw},
		{"disabled removal", []string{"*$removeparam=ref", "*$removeparam=ref,badfilter"}, raw},
		{"disabled exception", []string{"*$removeparam", "@@||shop.test^$removeparam", "@@||shop.test^$removeparam,badfilter"}, base},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := NewRuleSet()
			for _, line := range tc.rules {
				rs.AddLine(line)
			}
			if rs.ParseErrors() != 0 {
				t.Errorf("%d parse errors", rs.ParseErrors())
			}
			if got := rs.ApplyRemoveParams(raw, ctx); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if rs.ShouldBlockRequest(raw, ctx) || rs.MatchesException(raw, ctx) || rs.MatchesExceptionHost("shop.test") {
				t.Error("modifier leaked into request or host filtering")
			}
		})
	}
}

// A removal exception must never allow a request or opt a host out of decryption.
func TestRemoveParamExceptionIsolation(t *testing.T) {
	for _, line := range []string{"@@||shop.test^$removeparam=ref", "@@||shop.test^$removeparam", "@@$removeparam=ref"} {
		rs := NewRuleSet()
		rs.AddLine("||shop.test^")
		rs.AddLine(line)
		if !rs.ShouldBlock("https://shop.test/ads.js?ref=1") || !rs.IsHostBlocked("shop.test") {
			t.Errorf("%s cancelled a block", line)
		}
		if rule, ok := rs.MatchHostExceptionRule("shop.test"); ok {
			t.Errorf("unexpected passthrough %s", rule)
		}
		if _, err := ValidateEntry(line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
}

func TestInvalidRemoveParamDoesNotBlockOrAllow(t *testing.T) {
	for _, suffix := range []string{"removeparam=", "removeparam=/[/", "removeparam=ref,removeparam", "removeparam=ref,redirect=empty"} {
		for _, prefix := range []string{"||shop.test^$", "@@||shop.test^$"} {
			rs := NewRuleSet()
			rs.AddLine(prefix + suffix)
			const raw = "https://shop.test/?ref=value"
			if rs.ParseErrors() == 0 || rs.ShouldBlock(raw) || rs.MatchesExceptionHost("shop.test") || rs.ApplyRemoveParams(raw, MatchContext{}) != raw {
				t.Errorf("unsafe modifier %s%s", prefix, suffix)
			}
		}
	}
	for _, line := range []string{"$script", "@@$script", "$removeparam=ref,unknown", "$removeparam=ref,header=x-ad"} {
		rs := NewRuleSet()
		rs.AddLine(line)
		if rs.ParseErrors() == 0 {
			t.Errorf("unexpectedly accepted %q", line)
		}
	}
}

func TestRemoveParamRegexOptions(t *testing.T) {
	const raw = "https://shop.test/?src=Mail%20list&src=other&ref=keep"
	for _, prefix := range []string{"$", "$script,", "||shop.test^$", "*$"} {
		rs := NewRuleSet()
		rs.AddLine(prefix + "removeparam=/^src=mail list$/i")
		ctx := MatchContext{ResourceType: ResourceScript}
		if got := rs.ApplyRemoveParams(raw, ctx); got != "https://shop.test/?src=other&ref=keep" {
			t.Errorf("%s matched incorrectly: %s", prefix, got)
		}
		rs.AddLine("@@||shop.test^$removeparam=/^src=mail list$/i")
		if got := rs.ApplyRemoveParams(raw, ctx); got != raw || rs.MatchesExceptionHost("shop.test") {
			t.Errorf("%s exception failed: %s", prefix, got)
		}
	}
}

func TestRemoveParamRegexQuantifierAndBadfilter(t *testing.T) {
	const rule = "$doc,removeparam=/^num=[0-9]{2,4}$/,domain=shop.test"
	const raw = "https://shop.test/?num=12&num=1"
	rs := NewRuleSet()
	rs.AddLine(rule)
	ctx := MatchContext{ResourceType: ResourceDocument, PageDomain: "shop.test"}
	if got := rs.ApplyRemoveParams(raw, ctx); got != "https://shop.test/?num=1" {
		t.Errorf("quantifier or dollar anchor lost: %q", got)
	}
	if got := rs.ApplyRemoveParams(raw, MatchContext{ResourceType: ResourceDocument, PageDomain: "other.test"}); got != raw {
		t.Error("domain option lost")
	}
	rs.AddLine("$badfilter," + rule[1:])
	if got := rs.ApplyRemoveParams(raw, ctx); got != raw {
		t.Error("disabled regex still active")
	}
}

func TestBadfilterOptionSpacing(t *testing.T) {
	rs := NewRuleSet()
	rs.AddLine("||ads.test^$script")
	rs.AddLine("||ads.test^$badfilter, script")
	rs.AddLine("$script, removeparam=ref")
	rs.AddLine("$badfilter,script,removeparam=ref")
	const raw = "https://ads.test/?ref=value"
	ctx := MatchContext{ResourceType: ResourceScript}
	if rs.ShouldBlockRequest(raw, ctx) {
		t.Error("badfilter did not disable ordinary script block")
	}
	if rs.ApplyRemoveParams(raw, ctx) != raw {
		t.Error("badfilter did not disable spaced removal")
	}
}
