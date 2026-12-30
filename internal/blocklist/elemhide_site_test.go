package blocklist

import (
	"fmt"
	"runtime"
	"slices"
	"testing"
)

// referenceElementHiding is the per-domain scan the site lookups replace:
// every rule checked against the domain, in rule order.
func referenceElementHiding(rs *RuleSet, domain string) (generic, specific []string) {
	for _, rule := range rs.elemHideRules {
		if rule.Exception || !rule.appliesTo(domain) || rs.elemHideIdx.isExcepted(rule.Selector, domain) {
			continue
		}
		if len(rule.IncludeDomains) == 0 && len(rule.ExcludeDomains) == 0 {
			generic = append(generic, rule.Selector)
		} else {
			specific = append(specific, rule.Selector)
		}
	}
	return generic, specific
}

func siteRules() *RuleSet {
	rs := NewRuleSet()
	for _, line := range []string{
		"##.g1", "##.g2", "##.g1",
		"example.com##.s1", "example.com,other.org##.s2", "sub.example.com##.s3",
		"example.com,~deep.sub.example.com##.s4", "~example.com##.x1", "~a.test,~b.test##.x2",
		"google.*##.e1", "news.google.*##.e2", "google.*,~google.de##.e3", "~google.*##.e4",
		"example.com##.s1", "EXAMPLE.com##.upper", "example.com##.g2",
		"example.com#@#.g1", "sub.example.com#@#.s1", "~other.org#@#.s2", "google.*#@#.e1", "~example.com#@#.x2",
		"a.test,b.test##.ab", "b.test#@#.ab", "com##.tld",
	} {
		rs.AddLine(line)
	}
	return rs
}

var siteDomains = []string{
	"example.com", "sub.example.com", "deep.sub.example.com", "x.deep.sub.example.com", "notexample.com",
	"other.org", "www.other.org", "google.com", "google.de", "news.google.co.uk", "www.news.google.com",
	"google", "a.test", "b.test", "c.test", "com", "unrelated.net", "EXAMPLE.COM", "",
}

// Site lookups select what the per-domain scan did, in order, duplicates
// included, for each domain form the rules can name.
func TestElementHidingForDomainMatchesScan(t *testing.T) {
	rs := siteRules()
	for _, domain := range siteDomains {
		wantG, wantS := referenceElementHiding(rs, lower(domain))
		eh := rs.ElementHidingForDomain(domain)
		var gotG, gotS []string
		if eh != nil {
			gotG, gotS = eh.GenericSelectors, eh.SpecificSelectors
		}
		if !slices.Equal(gotG, wantG) || !slices.Equal(gotS, wantS) {
			t.Errorf("%q: generic %q specific %q, want %q %q", domain, gotG, gotS, wantG, wantS)
		}
	}
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func heapAfterGC() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// Looking up many sites leaves nothing behind in the rule set.
func TestElementHidingRetainsNoSiteState(t *testing.T) {
	rs := NewRuleSet()
	for i := range 200 {
		rs.AddLine(fmt.Sprintf("##.generic-%05d", i))
		rs.AddLine(fmt.Sprintf("site%05d.test##.scoped-%05d", i, i))
	}
	rs.ElementHidingForDomain("warm.test")
	before := heapAfterGC()
	for i := range 1000 {
		rs.ElementHidingForDomain(fmt.Sprintf("site%05d.test", i))
	}
	grown := int64(heapAfterGC()) - int64(before)
	runtime.KeepAlive(rs)
	if grown > 256<<10 {
		t.Errorf("rule set grew by %d KiB after 1,000 distinct sites", grown>>10)
	}
}

// Site lookups follow rules added after they were built, and concurrent
// first lookups build them once without racing.
func TestElementHidingSiteLookupsFollowRules(t *testing.T) {
	rs := siteRules()
	rs.PrepareElementHiding()
	if got := rs.ElementHidingForSite("www.late.test").Specific; slices.Contains(got, ".late") {
		t.Fatalf("unexpected %q", got)
	}
	rs.AddLine("late.test##.late")
	_, want := referenceElementHiding(rs, "www.late.test")
	if got := rs.ElementHidingForSite("www.late.test").Specific; !slices.Equal(got, want) || !slices.Contains(got, ".late") {
		t.Errorf("after adding a rule: %q, want %q", got, want)
	}
	fresh := siteRules()
	start := make(chan struct{})
	results := make(chan []string)
	for range 8 {
		go func() {
			<-start
			results <- fresh.ElementHidingForSite("sub.example.com").Specific
		}()
	}
	close(start)
	_, want = referenceElementHiding(fresh, "sub.example.com")
	for range 8 {
		if got := <-results; !slices.Equal(got, want) {
			t.Errorf("concurrent lookup %q, want %q", got, want)
		}
	}
}
