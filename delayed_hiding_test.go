package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ublproxy/internal/blocklist"
)

// FLT-02, RULE-04: nothing in the initial document matches these selectors.
func TestDelayedScopedCSS(t *testing.T) {
	p := selectorProxy(decisionRules(
		"example.com##.late", "example.com###late-id", "example.com##.a.b",
		"example.com##.excepted", "##.generic", "other.test##.other", "example.com#@#.personal",
	), []string{"example.com#@#.excepted", "example.com##.personal"})
	page := "<html><head></head><body>article</body></html>"
	for _, ip := range []string{"owner", "guest"} {
		head, _, _ := strings.Cut(filtered(t, p, "example.com", ip, page), "</head>")
		for sel, want := range map[string]bool{".late": true, "#late-id": true, ".a.b": true, ".excepted": ip == "guest", ".generic": false, ".other": false, ".personal": ip == "owner"} {
			if hidesSelector(head, sel) != want {
				t.Errorf("%s %s want %t", ip, sel, want)
			}
		}
	}
}

func TestGenericCSSBudget(t *testing.T) {
	p := selectorProxy(decisionRules("##.excepted", "##.first", "##.second", "##.third"), []string{"example.com#@#.excepted", "##.mine"})
	page := "<html><head></head><body class='first second'>article</body></html>"
	budget := len(buildElementHidingCSS([]string{".first"}))
	plan := p.htmlRules("example.com", "owner")
	if used := prototypeGenericCSS(plan, budget); used != budget {
		t.Errorf("used %d want %d", used, budget)
	}
	got := filterWithPlan(t, p, plan, page)
	for _, sel := range []string{".first", ".second"} {
		if strings.Count(got, sel+" {") != 1 {
			t.Errorf("expected %s exactly once: %s", sel, got)
		}
	}
	for _, sel := range []string{".excepted", ".third", ".mine"} {
		if hidesSelector(got, sel) {
			t.Errorf("unexpected %s", sel)
		}
	}
	if got := filtered(t, p, "example.com", "owner", "<html><body></body></html>"); got != "" {
		t.Errorf("shared plan changed: %s", got)
	}
}

// Test-only experiment. Share a CSS byte budget across both rule layers
// in list order. Leave over-budget selectors on the ordinary token path.
func prototypeGenericCSS(plan *htmlPlan, budget int) int {
	used := 0
	for i := range plan.segments {
		seg := &plan.segments[i]
		if seg.owned { // exclusion-only site rules
			continue
		}
		excluded := make(map[int32]bool, len(seg.excluded))
		for _, pos := range seg.excluded {
			excluded[pos] = true
		}
		for pos, sel := range seg.idx.simple {
			if excluded[int32(pos)] {
				continue
			}
			size := len(sel.text) + len(" { display: none !important; }\n")
			if size > budget-used {
				return used
			}
			used += size
			plan.always = append(plan.always, sel.text)
			seg.excluded = append(seg.excluded, int32(pos))
			plan.selectors--
		}
	}
	return used
}

// Compare per-response planning and the number of simple selectors covered.
// Use the same optional local list paths as BenchmarkFilterLists.
func BenchmarkGenericCSSBudget(b *testing.B) {
	rs := blocklist.NewRuleSet()
	if paths := os.Getenv("BENCH_FILTER_LISTS"); paths != "" {
		for _, path := range filepath.SplitList(paths) {
			if err := rs.LoadFile(path); err != nil {
				b.Fatal(err)
			}
		}
	} else {
		rs = manySelectorRules(5000)
	}
	p := selectorProxy(rs, nil)
	const host = "example.com"
	total := 0
	if plan := p.htmlRules(host, "guest"); plan != nil {
		for _, seg := range plan.segments {
			if !seg.owned {
				total += len(seg.idx.simple) - len(seg.excluded)
			}
		}
	}
	if total == 0 {
		b.Fatal("benchmark needs simple generic selectors")
	}
	for _, kb := range []int{0, 1, 4, 16} {
		b.Run(fmt.Sprintf("%dKiB", kb), func(b *testing.B) {
			var used, count int
			for b.Loop() {
				plan := p.htmlRules(host, "guest")
				before := plan.selectors
				if kb > 0 {
					used = prototypeGenericCSS(plan, kb*1024)
				}
				count = before - plan.selectors
			}
			b.ReportMetric(float64(used), "CSS-B")
			b.ReportMetric(float64(count), "promoted")
			b.ReportMetric(float64(total), "eligible")
		})
	}
}

func TestDelayedExcludeOnly(t *testing.T) {
	p := selectorProxy(decisionRules("~other.test##.wide"), []string{"~other.test##.mine"})
	empty := "<html><head></head><body></body></html>"
	present := "<html><head></head><body class='wide mine'></body></html>"
	for _, ip := range []string{"guest", "owner"} {
		if got := filtered(t, p, "example.com", ip, empty); got != "" {
			t.Errorf("%s: edited unmatched page %s", ip, got)
		}
		if got := filtered(t, p, "other.test", ip, present); got != "" {
			t.Errorf("%s: edited excluded page %s", ip, got)
		}
		if got := filtered(t, p, "example.com", ip, present); !hidesSelector(got, ".wide") || hidesSelector(got, ".mine") != (ip == "owner") {
			t.Errorf("%s: missing or leaked CSS %s", ip, got)
		}
	}
}

// RULE-04: both spellings share one selector in the two rule layers.
func TestHideOnlyStyleExceptions(t *testing.T) {
	const action = ":style(display:none!important)"
	p := selectorProxy(decisionRules("##.app"+action, "site.test##.promo", "site.test##.banner"+action,
		"site.test#@#.banner"), []string{"site.test#@#.app", "site.test#@#.promo" + action, "site.test##.mine" + action})
	page := "<html><head></head><body class='app'>article</body></html>"
	for _, ip := range []string{"owner", "guest"} {
		got := filtered(t, p, "site.test", ip, page)
		for sel, want := range map[string]bool{".app": ip == "guest", ".promo": ip == "guest", ".mine": ip == "owner", ".banner": false} {
			if hidesSelector(got, sel) != want || strings.Contains(got, ":style(") {
				t.Errorf("%s %s want hidden=%t: %s", ip, sel, want, got)
			}
		}
	}
}
