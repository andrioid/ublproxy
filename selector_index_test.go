package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"ublproxy/internal/blocklist"
	"ublproxy/internal/ca"
	"ublproxy/internal/store"
)

// #46: the selector data a rule set implies is derived once per rule set,
// not per response, and site and personal exceptions still apply per
// request. These tests hold that to the per-response merge it replaces
// (mergeElementHidingSelectors, then one index per page).

// manySelectorRules has n class and n id selectors (2n in all) that never
// match, plus extra lines: the shape of the benchmark's filter lists.
func manySelectorRules(n int, extra ...string) *blocklist.RuleSet {
	rs := blocklist.NewRuleSet()
	for i := range n {
		rs.AddLine(fmt.Sprintf("##.promo-%05d", i))
		rs.AddLine(fmt.Sprintf("###sponsor-%05d", i))
	}
	for _, line := range extra {
		rs.AddLine(line)
	}
	if rs.ParseErrors() > 0 {
		panic(fmt.Sprintf("rules did not parse: %v", extra))
	}
	return rs
}

// referenceHTMLRules is htmlRules as it was before rule-set derived data:
// every selector merged and indexed for each response.
func referenceHTMLRules(p *proxyHandler, host, clientIP string) *htmlPlan {
	baseline := p.getBaselineRules()
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)
	baselineEH, userEH := baseline.ElementHidingForDomain(host), userRS.ElementHidingForDomain(host)
	plan := &htmlPlan{p: p, host: host, clientIP: clientIP, credID: credID}
	plan.strip = (baseline != nil && (baseline.HostCount() > 0 || baseline.RuleCount() > 0)) ||
		(userRS != nil && (userRS.HostCount() > 0 || userRS.RuleCount() > 0))
	plan.scriptletTag = buildScriptletTag(baseline.ScriptletsForDomainWithExceptions(host, userRS), userRS.ScriptletsForDomain(host))
	pageURL := "https://" + host + "/"
	exc := baseline.CosmeticFilterExceptions(pageURL) | userRS.CosmeticFilterExceptions(pageURL)
	// Keep an independent per-response merge. Split each layer so the
	// reference can distinguish site selectors from generic ones.
	for _, layer := range []struct {
		base, user *blocklist.ElementHiding
		rs         *blocklist.RuleSet
	}{{baselineEH, nil, baseline}, {nil, userEH, userRS}} {
		for _, sel := range mergeElementHidingSelectors(layer.base, layer.user, userRS, host, exc|blocklist.CosmeticSpecificHide) {
			plan.addSelector(sel)
		}
		merged := mergeElementHidingSelectors(layer.base, layer.user, userRS, host, exc|blocklist.CosmeticGenericHide)
		site := layer.rs.ElementHidingForSite(host)
		for i, sel := range site.Specific {
			if len(merged) == 0 || merged[0] != sel {
				continue
			}
			merged = merged[1:]
			if site.ExcludeOnly[i] {
				plan.addSelector(sel)
			} else {
				plan.always = append(plan.always, sel)
			}
		}
		if len(merged) > 0 {
			panic("site selector order differs from reference merge")
		}
	}
	plan.kinds = injectedKinds{script: plan.scriptletTag != "", style: len(plan.always)+plan.selectors > 0}
	if !plan.strip && !plan.kinds.script && !plan.kinds.style {
		return nil
	}
	return plan
}

func htmlResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}
}

// filterWithPlan returns the page as plan edits it, or "" when unedited.
func filterWithPlan(t *testing.T, p *proxyHandler, plan *htmlPlan, page string) string {
	t.Helper()
	if plan == nil {
		return ""
	}
	var out bufferOutput
	handled, _, err := p.filterHTML(plan, htmlResponse(page), &out, true)
	if err != nil {
		t.Fatal(err)
	}
	if !handled {
		return ""
	}
	return string(out.Bytes())
}

// filtered is what a client gets for page, through the real path.
func filtered(t *testing.T, p *proxyHandler, host, clientIP, page string) string {
	t.Helper()
	out, _ := p.applyElementHiding(htmlResponse(page), host, clientIP)
	return string(out)
}

var selectorPages = []string{
	`<html><head></head><body><p>nothing to hide</p></body></html>`,
	`<html><head></head><body><div class="promo-00001 x">a</div><p>text</p></body></html>`,
	`<html><head><title>t</title></head><body><p>first</p><p id="sponsor-00002">late</p><i class="mine">m</i></body></html>`,
	`<html><head></head><body><b class="z y dup">order</b><b class="a b">compound</b><div class="c">c</div><span class="ex">ex</span></body></html>`,
	`<html><head></head><body><div id="gpt-slot-1">ad</div><p class="promo-00003">p</p></body></html>`,
}

// selectorScenarios cover ordering, duplicates, complex selectors, site and
// personal exceptions, cosmetic exception options and personal isolation.
func selectorScenarios() []struct {
	name, host, ip string
	baseline, user []string
} {
	common := []string{"##.dup", "##.dup", "example.com##.dup", "##.y", "##.z", "##.a.b", "##div.c", `##div[id^="gpt-slot"]`, "example.com##.ex"}
	return []struct {
		name, host, ip string
		baseline, user []string
	}{
		{"baseline", "example.com", "guest", common, nil},
		{"other host", "other.com", "guest", common, nil},
		{"site exception", "example.com", "guest", append([]string{"example.com#@#.promo-00001", "example.com#@#.dup"}, common...), nil},
		{"site exception elsewhere", "other.com", "guest", append([]string{"example.com#@#.promo-00001"}, common...), nil},
		{"personal exception owner", "example.com", "owner", common, []string{"example.com#@#.promo-00001", "example.com#@#.y", "example.com#@#sponsor-00002", "###sponsor-00002"}},
		{"personal exception guest", "example.com", "guest", common, []string{"example.com#@#.promo-00001", "example.com#@#.y"}},
		{"personal selectors", "example.com", "owner", common, []string{"##.mine", "##.dup", "example.com##.ex", "##.z", `##div[id^="gpt-slot"]`}},
		{"personal selectors guest", "example.com", "guest", common, []string{"##.mine"}},
		{"generichide", "example.com", "owner", append([]string{"@@||example.com^$generichide"}, common...), []string{"##.mine", "example.com##.ex"}},
		{"personal generichide", "example.com", "owner", common, []string{"@@||example.com^$generichide", "##.mine"}},
		{"specifichide", "example.com", "owner", append([]string{"@@||example.com^$specifichide"}, common...), []string{"##.mine", "example.com##.ex"}},
		{"complex site exception", "example.com", "guest", append([]string{`example.com#@#div[id^="gpt-slot"]`, "example.com#@#.a.b"}, common...), nil},
		{"complex personal exception", "example.com", "owner", common, []string{`example.com#@#div[id^="gpt-slot"]`, "example.com#@#div.c", "example.com#@#.dup"}},
		{"scoped forms", "sub.example.com", "owner", append([]string{"sub.example.com,~deep.sub.example.com##.c", "google.*,~google.de##.a.b", "~other.com##.z", "example.com#@#.y", "~sub.example.com#@#.dup"}, common...), []string{"sub.example.com#@#.z", "example.com##.mine", "~example.com##.ex"}},
		{"entity site", "news.google.co.uk", "owner", append([]string{"google.*##.y", "news.google.*#@#.y", "google.*##.dup", "~google.de##.z"}, common...), []string{"google.*##.mine", "google.*#@#.z"}},
		{"excluded subdomain", "deep.sub.example.com", "guest", append([]string{"sub.example.com,~deep.sub.example.com##.c", "example.com##.y"}, common...), nil},
		{"elemhide", "example.com", "guest", append([]string{"@@||example.com^$elemhide"}, common...), nil},
		{"personal only", "example.com", "owner", nil, []string{"##.promo-00001", "##.mine", "example.com#@#.mine"}},
	}
}

func selectorProxy(baseline *blocklist.RuleSet, user []string) *proxyHandler {
	p := newTestProxyHandler()
	p.baselineRules.Store(baseline)
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	if user != nil {
		p.userRules.Store("owner", decisionRules(user...))
	}
	return p
}

func TestHTMLPlanMatchesPerResponseMerge(t *testing.T) {
	for _, sc := range selectorScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			p := selectorProxy(manySelectorRules(50, sc.baseline...), sc.user)
			for i, page := range selectorPages {
				want := filterWithPlan(t, p, referenceHTMLRules(p, sc.host, sc.ip), page)
				// Twice: the second request reuses whatever the first derived.
				for range 2 {
					if got := filtered(t, p, sc.host, sc.ip, page); got != want {
						t.Errorf("page %d:\n got %q\nwant %q", i, got, want)
					}
				}
			}
		})
	}
}

// Per-response cost no longer grows with the rule set's selectors.
func TestHTMLRulesAllocationsIndependentOfListSize(t *testing.T) {
	baseline := manySelectorRules(10000, `##div[id^="gpt-slot"]`)
	selectors := len(baseline.GenericElementHideSelectors())
	p := selectorProxy(baseline, []string{"example.com#@#.promo-00001", "##.mine"})
	for _, ip := range []string{"guest", "owner"} {
		p.htmlRules("example.com", ip) // derive anything per rule set first
		if n := testing.AllocsPerRun(20, func() { p.htmlRules("example.com", ip) }); n > 200 {
			t.Errorf("%s: htmlRules allocates %.0f times per response with %d selectors", ip, n, selectors)
		}
	}
}

// A rule-set change applies from the next response: no selector from a
// replaced rule set, exception or personal list still matches.
func TestHTMLRulesFollowRuleSetChanges(t *testing.T) {
	const page = `<html><head></head><body><div class="promo-00001">a</div><p id="sponsor-00002">b</p></body></html>`
	p := selectorProxy(manySelectorRules(100), nil)
	hides := func(t *testing.T, ip, sel string) bool {
		t.Helper()
		return strings.Contains(filtered(t, p, "example.com", ip, page), sel+" { display: none")
	}
	if !hides(t, "owner", ".promo-00001") || !hides(t, "guest", ".promo-00001") {
		t.Fatal("baseline selector not applied")
	}
	t.Run("personal exception added, then removed", func(t *testing.T) {
		p.userRules.Store("owner", decisionRules("example.com#@#.promo-00001"))
		if hides(t, "owner", ".promo-00001") || !hides(t, "guest", ".promo-00001") {
			t.Error("exception not applied to its owner only")
		}
		p.userRules.Store("owner", decisionRules("##.unrelated"))
		if !hides(t, "owner", ".promo-00001") {
			t.Error("removed exception still applies")
		}
	})
	t.Run("site exception added", func(t *testing.T) {
		p.baselineRules.Store(manySelectorRules(100, "example.com#@##sponsor-00002"))
		if hides(t, "guest", "#sponsor-00002") || !hides(t, "guest", ".promo-00001") {
			t.Error("site exception not applied")
		}
		if !strings.Contains(filtered(t, p, "other.com", "guest", page), "#sponsor-00002 { display: none") {
			t.Error("site exception applied to another site")
		}
	})
	t.Run("selector removed from the rule set", func(t *testing.T) {
		p.baselineRules.Store(manySelectorRules(1))
		p.userRules.Store("owner", decisionRules("##.unrelated"))
		for _, ip := range []string{"guest", "owner"} {
			if out := filtered(t, p, "example.com", ip, page); out != "" {
				t.Errorf("%s: stale selector edited the page: %s", ip, out)
			}
		}
	})
}

// Responses racing rule-set reloads each see one whole rule set. The
// reload loop and the requests hand over through channels: each round
// publishes a rule set, releases the requests, and waits for all of them.
func TestHTMLRulesConcurrentReloads(t *testing.T) {
	const page = `<html><head></head><body><div class="promo-00001">a</div><p id="sponsor-00002">b</p></body></html>`
	sets := []*blocklist.RuleSet{
		manySelectorRules(500, "example.com#@#.promo-00001"),
		manySelectorRules(500, "example.com#@##sponsor-00002"),
		manySelectorRules(500, "@@||example.com^$generichide"),
	}
	p := selectorProxy(sets[0], []string{"example.com#@##sponsor-00002", "##.mine"})
	want := map[*blocklist.RuleSet]map[string]string{}
	for _, rs := range sets {
		p.baselineRules.Store(rs)
		want[rs] = map[string]string{}
		for _, ip := range []string{"guest", "owner"} {
			want[rs][ip] = filterWithPlan(t, p, referenceHTMLRules(p, "example.com", ip), page)
		}
	}
	const workers = 8
	type result struct{ ip, out string }
	start := make([]chan struct{}, workers)
	results := make(chan result)
	var wg sync.WaitGroup
	for w := range workers {
		start[w] = make(chan struct{})
		ip := []string{"guest", "owner"}[w%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range start[w] {
				results <- result{ip, filtered(t, p, "example.com", ip, page)}
			}
		}()
	}
	for round := range 30 {
		// Fresh rule sets on some rounds: their first requests race to use
		// data no request has derived yet.
		rs := sets[round%len(sets)]
		if round%4 == 3 {
			rs = manySelectorRules(500, []string{"example.com#@#.promo-00001", "example.com#@##sponsor-00002", "@@||example.com^$generichide"}[round%3])
			want[rs] = want[sets[round%3]]
		}
		p.baselineRules.Store(rs)
		for w := range workers {
			start[w] <- struct{}{}
		}
		for range workers {
			r := <-results
			if r.out != want[rs][r.ip] {
				t.Errorf("round %d %s:\n got %q\nwant %q", round, r.ip, r.out, want[rs][r.ip])
			}
		}
	}
	for w := range workers {
		close(start[w])
	}
	wg.Wait()
}

// mallocs counts allocations f makes, the first time it runs.
func mallocs(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.Mallocs - before.Mallocs
}

// Publishing a rule set derives its selector data, so the first response
// after a reload pays no more than later ones.
func TestRuleSetSelectorsDerivedWhenPublished(t *testing.T) {
	var rules strings.Builder
	for i := range 10000 {
		fmt.Fprintf(&rules, "##.promo-%05d\n###sponsor-%05d\n", i, i)
	}
	caCert, caKey, err := ca.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p := newProxyHandler(ca.NewCache(caCert, caKey), ca.EncodeCertPEM(caCert))
	dir := t.TempDir()
	source := filepath.Join(dir, "list.txt")
	if err := os.WriteFile(source, []byte(rules.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "rules.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SaveCredential("owner", []byte("key")); err != nil {
		t.Fatal(err)
	}
	for i := range 5000 {
		if _, err := db.CreateRule("owner", fmt.Sprintf("##.mine-%05d", i), ""); err != nil {
			t.Fatal(err)
		}
	}
	p.store = db
	p.sessions = newSessionMap()
	p.sessions.Set("owner", sessionEntry{CredentialID: "owner"})
	p.blocklistSources = []string{source}
	p.reloadBaseline()
	if got := len(p.getBaselineRules().GenericElementHideSelectors()); got != 20000 {
		t.Fatalf("baseline has %d generic selectors", got)
	}
	if n := mallocs(func() { p.htmlRules("example.com", "guest") }); n > 2000 {
		t.Errorf("first response after a baseline reload allocated %d times", n)
	}
	// The personal rule set loads on its owner's first response.
	p.getUserRules("owner")
	if n := mallocs(func() { p.htmlRules("example.com", "owner") }); n > 2000 {
		t.Errorf("first response after loading personal rules allocated %d times", n)
	}
}

// The derived index is shared, not copied or changed by any response.
func TestRuleSetSelectorsShared(t *testing.T) {
	baseline := manySelectorRules(200, `##div[id^="gpt-slot"]`, "example.com#@#.promo-00001", "example.com#@#div[id^=\"gpt-slot\"]")
	p := selectorProxy(baseline, []string{"##.mine", "other.com#@#.promo-00002"})
	idx := ruleSelectors(baseline)
	shape := func() [4]int { return [4]int{len(idx.simple), len(idx.always), len(idx.tokenSel), idx.selectors} }
	want := shape()
	for _, host := range []string{"example.com", "other.com", "a.example.com"} {
		for _, ip := range []string{"guest", "owner"} {
			plan := p.htmlRules(host, ip)
			if plan.segments[0].idx != idx || plan.segments[0].owned {
				t.Errorf("%s %s: plan does not share the baseline's derived index", host, ip)
			}
			plan.addSelector(".extra") // a later segment, never the shared one
		}
	}
	if ruleSelectors(baseline) != idx || shape() != want {
		t.Errorf("derived index changed: %v, want %v", shape(), want)
	}
	if user := p.getUserRules("owner"); ruleSelectors(user) == idx {
		t.Error("personal rules share the baseline's index")
	}
}

// sharedTokenRules has n compound selectors that all need class "shared"
// (listed first, so every selector is under that token, or last), some
// listed twice, with every excepted-th one excepted on example.com (each
// exception listed twice). The personal rules except some of the same
// selectors again plus others.
func sharedTokenRules(n, excepted int, sharedFirst bool) (baseline *blocklist.RuleSet, personal []string) {
	format := ".c%05d.shared"
	if sharedFirst {
		format = ".shared.c%05d"
	}
	var lines []string
	for i := range n {
		sel := fmt.Sprintf(format, i)
		lines = append(lines, "##"+sel)
		if i%10 == 0 {
			lines = append(lines, "##"+sel)
		}
		if i%excepted == 0 {
			lines = append(lines, "example.com#@#"+sel, "example.com#@#"+sel)
		}
		if i%(2*excepted) == 0 || i%7 == 3 {
			personal = append(personal, "example.com#@#"+sel)
		}
	}
	return decisionRules(lines...), personal
}

// #46 review: exceptions on selectors that share a token must not cost a
// scan of that token's whole list each. Applying them costs at most about
// one pass over the rule set's selectors, counted in comparisons.
func TestExceptionMaskWorkIsLinear(t *testing.T) {
	for _, n := range []int{1000, 2000, 4000} {
		baseline, personal := sharedTokenRules(n, 2, true)
		p := selectorProxy(baseline, personal)
		simple := len(ruleSelectors(baseline).simple)
		for _, ip := range []string{"guest", "owner"} {
			plan := p.htmlRules("example.com", ip)
			if plan.maskWork > 2*simple {
				t.Errorf("%d selectors, %s: masking took %d comparisons, want at most %d", n, ip, plan.maskWork, 2*simple)
			}
		}
	}
}

// Both ways of applying exceptions (by token, or one pass over the list)
// give the per-response merge's selectors, order and duplicates.
func TestExceptionMaskSharedTokens(t *testing.T) {
	var page strings.Builder
	page.WriteString("<html><head></head><body>")
	for i := 299; i >= 0; i -= 3 {
		fmt.Fprintf(&page, `<p class="c%05d shared c%05d">x</p>`, i, (i+150)%300)
	}
	page.WriteString("</body></html>")
	for _, tc := range []struct {
		excepted    int
		sharedFirst bool
		onePass     bool // the exceptions' token lists outgrow the selectors
	}{{2, true, true}, {100, true, true}, {2, false, false}, {100, false, false}} {
		baseline, personal := sharedTokenRules(300, tc.excepted, tc.sharedFirst)
		p := selectorProxy(baseline, personal)
		simple := len(ruleSelectors(baseline).simple)
		for _, host := range []string{"example.com", "other.com"} {
			for _, ip := range []string{"guest", "owner"} {
				want := filterWithPlan(t, p, referenceHTMLRules(p, host, ip), page.String())
				if got := filtered(t, p, host, ip, page.String()); got != want {
					t.Errorf("%+v, %s %s:\n got %q\nwant %q", tc, host, ip, got, want)
				}
				if host == "example.com" {
					if work := p.htmlRules(host, ip).maskWork; (work == simple) != tc.onePass {
						t.Errorf("%+v, %s: %d comparisons for %d selectors; one pass expected: %v", tc, ip, work, simple, tc.onePass)
					}
				}
			}
		}
	}
}

// bytesAllocated counts the bytes f allocates.
func bytesAllocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// siteScopedRules adds site-scoped selectors and exceptions to the 20,000
// generic ones, as real lists have.
func siteScopedRules() *blocklist.RuleSet {
	var extra []string
	for i := range 2000 {
		extra = append(extra, fmt.Sprintf("site%05d.test,~www.site%05d.test##.scoped-%05d", i, i, i), fmt.Sprintf("site%05d.test#@#.promo-%05d", i, i))
	}
	return manySelectorRules(10000, extra...)
}

// #46 architect decision: a response on a site the proxy has not seen
// before costs no more than one on a site it has, and no visited site is
// retained by the rule sets.
func TestHTMLRulesPerSiteCost(t *testing.T) {
	p := selectorProxy(siteScopedRules(), []string{"site00001.test#@#.scoped-00001", "##.mine"})
	p.htmlRules("warm.test", "owner")
	for i, ip := range []string{"guest", "owner"} {
		host := fmt.Sprintf("site%05d.test", 10+i)
		if n := bytesAllocated(func() { p.htmlRules(host, ip) }); n > 192<<10 {
			t.Errorf("%s: first response on a new site allocated %d KiB", ip, n>>10)
		}
	}
	before := heapAfterGC()
	for i := range 1000 {
		p.htmlRules(fmt.Sprintf("site%05d.test", i), []string{"guest", "owner"}[i%2])
	}
	grown := int64(heapAfterGC()) - int64(before)
	runtime.KeepAlive(p)
	if grown > 256<<10 {
		t.Errorf("rule sets grew by %d KiB after responses on 1,000 distinct sites", grown>>10)
	}
}

func heapAfterGC() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
