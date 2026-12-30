package blocklist

import (
	"strings"
	"testing"
)

// NET-03: exclusion identity is source plus trimmed original text, not the
// synthetic host pattern or a line number. Duplicates in that source all pause.
func TestSourceExclusionAndIdentity(t *testing.T) {
	rs := NewRuleSet()
	text := "!#if ext_ublock\n 0.0.0.0 ads.example # comment \n0.0.0.0 ads.example # comment\nexample.com##.ad\nexample.com##+js(nowebrtc)\n!#endif\n!#if false\n||inactive.example^\n!#endif\n"
	err := rs.LoadSource(strings.NewReader(text), "list-a", func(e SourceEntry) bool {
		return e.Text == "example.com##.ad" || e.Text == "example.com##+js(nowebrtc)"
	})
	if err != nil {
		t.Fatal(err)
	}
	refs := rs.SourceEntries("||ads.example^")
	if len(refs) != 1 || refs[0].Source != "list-a" || refs[0].Text != "0.0.0.0 ads.example # comment" {
		t.Fatalf("refs=%+v", refs)
	}
	if rs.ElementHidingForDomain("example.com") != nil || len(rs.ScriptletsForDomain("example.com")) != 0 {
		t.Fatal("excluded cosmetic/scriptlet active")
	}
	if len(rs.SourceEntries("||inactive.example^")) != 0 {
		t.Fatal("inactive directive entry advertised")
	}
	rs = NewRuleSet()
	if err := rs.LoadSource(strings.NewReader(text), "list-a", func(e SourceEntry) bool { return strings.HasPrefix(e.Text, "0.0.0.0") }); err != nil {
		t.Fatal(err)
	}
	if rs.IsHostBlocked("ads.example") {
		t.Fatal("duplicate host entry survived exclusion")
	}
	if err := rs.LoadSource(strings.NewReader("||ads.example^"), "list-b", nil); err != nil {
		t.Fatal(err)
	}
	if !rs.IsHostBlocked("ads.example") {
		t.Fatal("another source incorrectly suppressed")
	}
}
