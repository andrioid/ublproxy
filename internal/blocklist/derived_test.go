package blocklist

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// Concurrent first uses build derived data once and all see the same value.
func TestDerivedBuildsOnce(t *testing.T) {
	rs := NewRuleSet()
	var builds atomic.Int32
	start := make(chan struct{})
	got := make([]any, 16)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got[i] = rs.Derived(func(*RuleSet) any { builds.Add(1); return new(int) })
		}()
	}
	close(start)
	wg.Wait()
	if builds.Load() != 1 {
		t.Fatalf("built %d times", builds.Load())
	}
	for _, v := range got {
		if v != got[0] {
			t.Fatal("callers got different values")
		}
	}
}

// Generic selectors less a domain's exceptions are that domain's generic
// selectors, in order: the HTML filter relies on it.
func TestGenericSelectorsLessExceptions(t *testing.T) {
	rs := NewRuleSet()
	for _, line := range []string{"##.a", "##.b", "##.a", "example.com##.c", "~other.com##.d", "##.e", "example.com#@#.a", "sub.example.com#@#.e", "other.com#@#.b"} {
		rs.AddLine(line)
	}
	if got := rs.GenericElementHideSelectors(); !slices.Equal(got, []string{".a", ".b", ".a", ".e"}) {
		t.Fatalf("generic %q", got)
	}
	for _, domain := range []string{"example.com", "sub.example.com", "other.com", "Unrelated.org"} {
		excepted := rs.ElementHideExceptionSelectors(domain)
		var want []string
		for _, sel := range rs.GenericElementHideSelectors() {
			if !slices.Contains(excepted, sel) {
				want = append(want, sel)
			}
		}
		var got []string
		if eh := rs.ElementHidingForDomain(domain); eh != nil {
			got = eh.GenericSelectors
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: domain generic %q, derived less exceptions %q", domain, got, want)
		}
	}
}
