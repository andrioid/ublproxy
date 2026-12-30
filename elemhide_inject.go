package main

import (
	"bytes"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"ublproxy/internal/blocklist"
)

// elementHidingStats reports what the proxy did to an HTML response. It stays
// in the proxy (debug logs, tests): SEC-09 rules out reporting it to the page,
// since anything in the response, headers included, is readable by its scripts.
type elementHidingStats struct {
	Modified bool // true if the response body was changed
	Hidden   int  // CSS element-hiding selectors injected
	Stripped int  // HTML elements (script/iframe/object/embed) removed
}

// styleCloseRe matches </style in any case — used to prevent XSS via
// user-created CSS rules that contain a closing </style> tag.
var styleCloseRe = regexp.MustCompile(`(?i)</style`)

// voidElements are HTML elements that have no closing tag.
var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true,
	"embed": true, "hr": true, "img": true, "input": true,
	"link": true, "meta": true, "param": true, "source": true,
	"track": true, "wbr": true,
}

// srcBlockableTags maps element names to the attribute that carries their
// external resource URL. If the resolved URL is blocked, the element is stripped.
var srcBlockableTags = map[string]string{
	"script": "src",
	"iframe": "src",
	"object": "data",
	"embed":  "src",
}

// srcTagResourceType is the resource type the browser would use when loading
// each srcBlockableTags element, so type-restricted rules ($script,
// $subdocument, $object) are evaluated against the right type.
var srcTagResourceType = map[string]blocklist.ResourceType{
	"script": blocklist.ResourceScript,
	"iframe": blocklist.ResourceSubdocument,
	"object": blocklist.ResourceObject,
	"embed":  blocklist.ResourceObject,
}

// srcBlockContext carries the page context needed to resolve relative src
// attributes and check them against URL blocking rules. Uses the proxy's
// layered shouldBlock for per-user rule evaluation.
type srcBlockContext struct {
	scheme   string
	host     string
	proxy    *proxyHandler
	clientIP string
}

// resolveSrc resolves an element's src attribute to an absolute URL.
// Protocol-relative (//host/path), absolute (/path), and fully qualified
// URLs are all handled.
func (sc srcBlockContext) resolveSrc(src string) string {
	if strings.HasPrefix(src, "//") {
		return sc.scheme + ":" + src
	}
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		return src
	}
	if strings.HasPrefix(src, "/") {
		return sc.scheme + "://" + sc.host + src
	}
	return sc.scheme + "://" + sc.host + "/" + src
}

// applyElementHiding checks if the response is HTML and applies CSS-based
// element hiding, src-based resource stripping, and scriptlet injection.
// Elements that load external resources (script, iframe, object, embed) whose
// URL resolves to a blocked address are stripped from the DOM. All other element
// hiding selectors are applied via CSS display:none injection only — content
// elements are never removed from the DOM to avoid stripping legitimate page
// content that happens to match generic selectors.
// Being signed in never changes a page by itself (SEC-09): only rules decide
// what is injected, so guests and users with the same rules get the same HTML.
// It is the buffered form of filterHTML, which handleHTTP streams: the same
// decisions, with the whole edited body returned at once. Returns the
// modified body, or nil with resp (and its body) unchanged when the page
// was not edited. Handles gzip, brotli, and zstd compressed responses.
func (p *proxyHandler) applyElementHiding(resp *http.Response, host, clientIP string) ([]byte, elementHidingStats) {
	plan := p.planHTML(resp, host, clientIP)
	if plan == nil {
		return nil, elementHidingStats{}
	}
	var out bufferOutput
	handled, stats, err := p.filterHTML(plan, resp, &out, true)
	if !handled || err != nil {
		return nil, elementHidingStats{}
	}
	body := out.Bytes()
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return body, stats
}

// mergeElementHidingSelectors collects element hiding selectors from baseline
// and user RuleSets for a specific domain. User #@# exception rules suppress
// matching baseline ## selectors. Cosmetic exceptions ($elemhide, $generichide,
// $specifichide) are applied to suppress categories of selectors.
// Returns nil if no selectors apply.
func mergeElementHidingSelectors(baseline, user *blocklist.ElementHiding, userRS *blocklist.RuleSet, domain string, cosmeticExc blocklist.CosmeticFilter) []string {
	// $elemhide disables all element hiding
	if cosmeticExc&blocklist.CosmeticElemHide != 0 {
		return nil
	}

	var selectors []string

	// Add baseline selectors, filtering out any excepted by user #@# rules
	// or cosmetic exception options
	if baseline != nil {
		if cosmeticExc&blocklist.CosmeticGenericHide == 0 {
			for _, sel := range baseline.GenericSelectors {
				if userRS != nil && userRS.IsElementHideExcepted(sel, domain) {
					continue
				}
				selectors = append(selectors, sel)
			}
		}
		if cosmeticExc&blocklist.CosmeticSpecificHide == 0 {
			for _, sel := range baseline.SpecificSelectors {
				if userRS != nil && userRS.IsElementHideExcepted(sel, domain) {
					continue
				}
				selectors = append(selectors, sel)
			}
		}
	}

	// Add user selectors (their own internal exceptions already applied)
	if user != nil {
		if cosmeticExc&blocklist.CosmeticGenericHide == 0 {
			selectors = append(selectors, user.GenericSelectors...)
		}
		if cosmeticExc&blocklist.CosmeticSpecificHide == 0 {
			selectors = append(selectors, user.SpecificSelectors...)
		}
	}

	return selectors
}

// buildElementHidingCSS produces a display:none stylesheet with one rule per
// selector. Browsers drop a whole rule when any selector in its list is
// invalid, so a selector one browser doesn't support (an unknown pseudo-class,
// a namespace prefix) would otherwise disable every selector grouped with it
// (SEC-05). It also keeps each rule well under browser selector limits.
// Returns empty string if the list is empty.
func buildElementHidingCSS(selectors []string) string {
	var b strings.Builder
	for _, sel := range selectors {
		b.WriteString(sel)
		b.WriteString(" { display: none !important; }\n")
	}
	return b.String()
}

// buildScriptletTag generates a <script> tag containing all applicable
// scriptlets for the current page, merged from baseline and user rulesets.
// Each scriptlet is resolved to JavaScript via ScriptletSource and wrapped
// in a single <script> tag. Returns empty string if no scriptlets apply.
func buildScriptletTag(baselineScriptlets, userScriptlets []*blocklist.ScriptletRule) string {
	if len(baselineScriptlets) == 0 && len(userScriptlets) == 0 {
		return ""
	}

	var b strings.Builder
	wrote := false

	for _, s := range baselineScriptlets {
		js := blocklist.ScriptletSource(s.Name, s.Args)
		if js != "" {
			b.WriteString(js)
			wrote = true
		}
	}
	for _, s := range userScriptlets {
		js := blocklist.ScriptletSource(s.Name, s.Args)
		if js != "" {
			b.WriteString(js)
			wrote = true
		}
	}

	if !wrote {
		return ""
	}

	return "<script>" + b.String() + "</script>"
}

// copyBytes returns a copy of b. The tokenizer's Raw() returns a slice into
// an internal buffer that is overwritten on the next call, so we must copy.
func copyBytes(b []byte) []byte {
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

// collectAttrs reads all attributes from the tokenizer for the current tag.
// Like browsers, it keeps the first of duplicate attributes.
func collectAttrs(tokenizer *html.Tokenizer, hasAttr bool) map[string]string {
	attrs := make(map[string]string)
	if !hasAttr {
		return attrs
	}
	for {
		key, val, more := tokenizer.TagAttr()
		name := strings.ToLower(string(key))
		if _, dup := attrs[name]; !dup {
			attrs[name] = string(val)
		}
		if !more {
			break
		}
	}
	return attrs
}

// skipUntilClose consumes tokens until the matching end tag for the given
// tag name is found, tracking nesting depth for same-name tags.
func skipUntilClose(tokenizer *html.Tokenizer, tagName string) {
	depth := 1
	for depth > 0 {
		tt := tokenizer.Next()
		switch tt {
		case html.ErrorToken:
			return
		case html.StartTagToken:
			tn, _ := tokenizer.TagName()
			if string(tn) == tagName { // TagName is already lowercase
				depth++
			}
		case html.EndTagToken:
			tn, _ := tokenizer.TagName()
			if string(tn) == tagName { // TagName is already lowercase
				depth--
			}
		}
	}
}

// indexCaseInsensitive finds needle in haystack without allocating a
// full lowercase copy. needle must already be lowercase.
func indexCaseInsensitive(haystack, needle []byte) int {
	if len(needle) > len(haystack) {
		return -1
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		if bytes.EqualFold(haystack[i:i+len(needle)], needle) {
			return i
		}
	}
	return -1
}
