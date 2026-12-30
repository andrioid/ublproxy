package main

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestExtractHTMLTokens(t *testing.T) {
	html := []byte(`<html>
		<head><title>Test</title></head>
		<body>
			<div class="container main-content" id="page">
				<aside class="augl fluid" id="slot-632">Ad</aside>
				<p class="text">Hello</p>
				<span class="augl-wide">Wide</span>
				<img src="test.png">
			</div>
		</body>
	</html>`)

	tokens := extractHTMLTokens(html)

	// Check classes
	wantClasses := []string{"container", "main-content", "augl", "fluid", "text", "augl-wide"}
	for _, c := range wantClasses {
		if !tokens.classes[c] {
			t.Errorf("missing class %q", c)
		}
	}

	// Check IDs
	wantIDs := []string{"page", "slot-632"}
	for _, id := range wantIDs {
		if !tokens.ids[id] {
			t.Errorf("missing id %q", id)
		}
	}

	// Check that non-existent tokens are absent
	if tokens.classes["nonexistent"] {
		t.Error("should not contain class 'nonexistent'")
	}
	if tokens.ids["nonexistent"] {
		t.Error("should not contain id 'nonexistent'")
	}
}

func TestExtractHTMLTokensEmpty(t *testing.T) {
	tokens := extractHTMLTokens([]byte(`<html><body><p>No classes or ids</p></body></html>`))
	if len(tokens.classes) != 0 {
		t.Errorf("expected no classes, got %d", len(tokens.classes))
	}
	if len(tokens.ids) != 0 {
		t.Errorf("expected no ids, got %d", len(tokens.ids))
	}
}

func TestSelectorMatchesTokens(t *testing.T) {
	tokens := htmlTokens{
		classes: map[string]bool{
			"ad-banner": true,
			"container": true,
			"augl":      true,
			"fluid":     true,
			"mt-5":      true,
			"mb-5":      true,
			"augl-wide": true,
			"sponsored": true,
		},
		ids: map[string]bool{
			"slot-668": true,
			"page":     true,
		},
	}

	tests := []struct {
		selector string
		want     bool
		desc     string
	}{
		// Simple class selectors
		{".ad-banner", true, "class present"},
		{".nonexistent", false, "class absent"},
		{".augl", true, "class present"},

		// Simple ID selectors
		{"#slot-668", true, "id present"},
		{"#missing-id", false, "id absent"},
		{"#page", true, "id present"},

		// Compound class selectors (.a.b)
		{".mt-5.mb-5", true, "both classes present"},
		{".mt-5.nonexistent", false, "one class missing"},
		{".augl.fluid", true, "both classes present"},

		// Tag + class
		{"div.ad-banner", true, "class present (tag ignored for matching)"},
		{"aside.augl", true, "class present"},

		// Tag + ID
		{"div#page", true, "id present"},
		{"div#missing", false, "id absent"},

		// Attribute selectors — always included (can't pre-match)
		{`div[class^="col-"]`, true, "attribute selector always matches"},
		{`[data-ad]`, true, "attribute selector always matches"},
		{`a[href^="/ads/"]`, true, "attribute selector always matches"},

		// Complex selectors with combinators — always included
		{"div .ad-child", true, "descendant combinator always matches"},
		{"div > .ad-child", true, "child combinator always matches"},
		{"div + .sibling", true, "adjacent sibling always matches"},
		{"div ~ .sibling", true, "general sibling always matches"},

		// Pseudo-classes — always included
		{".foo:has(.bar)", true, "pseudo-class always matches"},
		{":not(.foo)", true, "pseudo-class always matches"},

		// Tag-only selectors — always included (too broad to pre-filter)
		{"aside", true, "tag-only always matches"},
		{"div", true, "tag-only always matches"},
	}

	for _, tt := range tests {
		got := selectorMatchesTokens(tt.selector, tokens)
		if got != tt.want {
			t.Errorf("selectorMatchesTokens(%q) = %v, want %v (%s)", tt.selector, got, tt.want, tt.desc)
		}
	}
}

func TestFilterSelectorsAgainstHTML(t *testing.T) {
	html := []byte(`<html><head></head><body>
		<aside class="augl" id="slot-668">Ad</aside>
		<div class="mt-5 mb-5">Spacer</div>
		<p>Content</p>
	</body></html>`)

	selectors := []string{
		".augl",         // matches class="augl"
		".nonexistent",  // no match
		"#slot-668",     // matches id="slot-668"
		"#missing",      // no match
		".mt-5.mb-5",    // matches both classes
		".mt-5.missing", // one class missing
		".ad-banner",    // no match
		`div[data-ad]`,  // attribute selector — always included
		"div .child",    // combinator — always included
	}

	filtered := filterSelectors(selectors, html)

	want := map[string]bool{
		".augl":        true,
		"#slot-668":    true,
		".mt-5.mb-5":   true,
		`div[data-ad]`: true,
		"div .child":   true,
	}

	if len(filtered) != len(want) {
		t.Errorf("filtered %d selectors, want %d: %v", len(filtered), len(want), filtered)
	}
	for _, sel := range filtered {
		if !want[sel] {
			t.Errorf("unexpected selector in filtered output: %q", sel)
		}
	}
}

// SEC-05: each selector gets its own rule. Browsers drop a whole rule when
// any selector in its list is invalid, so grouping would let one selector
// the browser doesn't support (":foo", "svg|a") disable every other one.
func TestBuildElementHidingCSSOneRulePerSelector(t *testing.T) {
	selectors := []string{".a", ".ad:foo", "svg|a", ".b"}
	css := buildElementHidingCSS(selectors)
	lines := strings.Split(strings.TrimSpace(css), "\n")
	if len(lines) != len(selectors) {
		t.Fatalf("got %d rules, want %d:\n%s", len(lines), len(selectors), css)
	}
	for i, sel := range selectors {
		if want := sel + " { display: none !important; }"; lines[i] != want {
			t.Errorf("rule %d = %q, want %q", i, lines[i], want)
		}
	}
}

func TestBuildElementHidingCSSEmpty(t *testing.T) {
	css := buildElementHidingCSS(nil)
	if css != "" {
		t.Errorf("expected empty string for nil selectors, got %q", css)
	}
}

// extractHTMLTokens does a fast pass over the HTML to collect all class
// names and id attribute values. It uses the tokenizer (not a full DOM
// parse) so it's O(n) in document size with minimal allocation.
func extractHTMLTokens(src []byte) htmlTokens {
	tokens := htmlTokens{
		classes: make(map[string]bool),
		ids:     make(map[string]bool),
	}

	tokenizer := html.NewTokenizer(bytes.NewReader(src))
	for {
		tt := tokenizer.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}

		for {
			key, val, more := tokenizer.TagAttr()
			k := string(key)
			if k == "class" {
				for _, c := range strings.Fields(string(val)) {
					tokens.classes[c] = true
				}
			} else if k == "id" {
				v := strings.TrimSpace(string(val))
				if v != "" {
					tokens.ids[v] = true
				}
			}
			if !more {
				break
			}
		}
	}

	return tokens
}

// filterSelectors returns the selectors the streaming filter would inject for
// a whole page: those it cannot pre-check plus those whose classes or id the
// page contains.
func filterSelectors(selectors []string, htmlBody []byte) []string {
	plan := &htmlPlan{byClass: map[string][]int{}, byID: map[string][]int{}}
	var matched []string
	for _, sel := range selectors {
		simple, ok := splitSelector(sel)
		if !ok {
			matched = append(matched, sel)
			continue
		}
		i := len(plan.simple)
		plan.simple = append(plan.simple, simple)
		if simple.id != "" {
			plan.byID[simple.id] = append(plan.byID[simple.id], i)
		}
		for _, c := range simple.classes {
			plan.byClass[c] = append(plan.byClass[c], i)
		}
	}
	f := newTestHTMLFilter(plan, htmlBody)
	for !f.step() {
	}
	return append(matched, f.pending...)
}

// newTestHTMLFilter runs the production token filter over a whole page,
// without committing, so tests can inspect its decisions.
func newTestHTMLFilter(plan *htmlPlan, page []byte) *htmlFilter {
	f := &htmlFilter{plan: plan, tz: html.NewTokenizer(bytes.NewReader(page)), seenClass: map[string]bool{}, seenID: map[string]bool{}}
	f.remaining = make([]int, len(plan.simple))
	for i, s := range plan.simple {
		f.remaining[i] = len(s.classes)
		if s.id != "" {
			f.remaining[i] = 1
		}
	}
	return f
}

// stripBlockedResources runs only the production stripping on a page.
func stripBlockedResources(src []byte, sc srcBlockContext) ([]byte, int) {
	plan := &htmlPlan{p: sc.proxy, host: sc.host, clientIP: sc.clientIP, strip: true, byClass: map[string][]int{}, byID: map[string][]int{}}
	f := newTestHTMLFilter(plan, src)
	f.sc = sc
	for !f.step() {
	}
	return f.out.Bytes(), f.stripped
}
