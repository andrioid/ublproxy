package main

import (
	"bytes"
	htmlpkg "html"
	"io"
	"log/slog"
	"net/http"
	"regexp"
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
// Returns the modified body and true, or nil and false if unmodified.
// Handles gzip, brotli, and zstd compressed responses transparently.
func (p *proxyHandler) applyElementHiding(resp *http.Response, host, clientIP string) ([]byte, elementHidingStats) {
	// INT-02: range offsets refer to the upstream representation's exact bytes.
	// Skip before reading: injection or recompression would invalidate them.
	_, hasContentRange := resp.Header["Content-Range"]
	if resp.StatusCode == http.StatusPartialContent || hasContentRange {
		return nil, elementHidingStats{}
	}

	contentType := resp.Header.Get("Content-Type")
	if !strings.Contains(contentType, "text/html") {
		return nil, elementHidingStats{}
	}

	baseline := p.getBaselineRules()
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)

	// Merge element hiding from baseline and user rules
	var baselineEH, userEH *blocklist.ElementHiding
	if baseline != nil {
		baselineEH = baseline.ElementHidingForDomain(host)
	}
	if userRS != nil {
		userEH = userRS.ElementHidingForDomain(host)
	}

	hasURLRules := (baseline != nil && (baseline.HostCount() > 0 || baseline.RuleCount() > 0)) ||
		(userRS != nil && (userRS.HostCount() > 0 || userRS.RuleCount() > 0))

	// Collect scriptlet rules for this domain from both rulesets
	scriptletTag := buildScriptletTag(
		baseline.ScriptletsForDomainWithExceptions(host, userRS),
		userRS.ScriptletsForDomain(host),
	)

	// Nothing to do if there are no rules
	if baselineEH == nil && userEH == nil && !hasURLRules && scriptletTag == "" {
		return nil, elementHidingStats{}
	}

	encoding, acceptable := outputEncoding(resp)
	if !acceptable {
		return nil, elementHidingStats{}
	}
	body, err := readHTML(resp)
	if err != nil {
		slog.Warn("elemhide/skip", "reason", "decompression failed", "host", host, "err", err)
		return nil, elementHidingStats{}
	}

	var stats elementHidingStats
	stats.Modified = true

	// SEC-07: only pages with a policy get a nonce, so other pages keep the
	// exact markup they always had.
	var nonce string
	if hasPolicyHeaders(resp.Header) || hasMetaPolicy(body) {
		nonce = newNonce()
	}
	injected := false

	// For src-based resource stripping, use the layered shouldBlock
	// approach via a proxy-aware srcBlockContext.
	sc := srcBlockContext{scheme: "https", host: host, proxy: p, clientIP: clientIP}
	modified, strippedCount := stripBlockedResources(body, sc)
	stats.Stripped = strippedCount

	// Check cosmetic filter exceptions ($elemhide, $generichide, $specifichide)
	pageURL := "https://" + host + "/"
	cosmeticExc := baseline.CosmeticFilterExceptions(pageURL) |
		userRS.CosmeticFilterExceptions(pageURL)

	// Merge baseline + user element hiding selectors, then filter to only
	// those that match classes/IDs actually present in the HTML. This avoids
	// injecting tens of thousands of global selectors that don't apply.
	allSelectors := mergeElementHidingSelectors(baselineEH, userEH, userRS, host, cosmeticExc)
	selectors := filterSelectors(allSelectors, modified)
	css := buildElementHidingCSS(selectors)
	if css != "" {
		safeCSS := styleCloseRe.ReplaceAllString(css, `<\/style`)
		styleTag := []byte(withNonce("<style>"+safeCSS+"</style>", nonce))
		modified = injectStyleTag(modified, styleTag)
		injected = true
		stats.Hidden = len(selectors)
		rule := truncateRule(strings.Join(selectors, ", "), 80)
		p.logActivity(ActivityElementHidden, host, "", rule, clientIP, credID)
		logElementHidden(host, rule, clientIP, credID)
	}

	// Inject scriptlets before </head> for earliest execution
	if scriptletTag != "" {
		modified = injectBeforeClose(modified, []byte(withNonce(scriptletTag, nonce)), []byte("</head>"), []byte("</body>"), []byte("</html>"))
		injected = true
	}

	relaxPolicy := nonce != "" && injected
	if relaxPolicy {
		modified = allowNonceInMetaPolicies(modified, nonce)
	}

	modified, err = encodeHTML(modified, encoding)
	if err != nil {
		slog.Warn("elemhide/skip", "reason", "compression failed", "host", host, "err", err)
		return nil, elementHidingStats{}
	}
	if relaxPolicy {
		allowNonceInHeaders(resp.Header, nonce)
		slog.Debug("csp/relaxed", "host", host)
	}
	setHTMLRepresentation(resp, modified, encoding)
	slog.Debug("elemhide/applied", "host", host, "hidden", stats.Hidden, "stripped", stats.Stripped, "ip", clientIP)

	return modified, stats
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

// maxSelectorsPerRule limits the number of selectors in a single CSS rule.
// Chrome truncates rules that exceed its internal selector limit (~4096),
// silently breaking element hiding. Chunking into multiple rules avoids this.
const maxSelectorsPerRule = 4096

// buildElementHidingCSS produces a display:none stylesheet from a list of
// CSS selectors. Rules are chunked to stay within browser selector limits.
// Returns empty string if the list is empty.
func buildElementHidingCSS(selectors []string) string {
	if len(selectors) == 0 {
		return ""
	}
	if len(selectors) <= maxSelectorsPerRule {
		return strings.Join(selectors, ",\n") + " {\n  display: none !important;\n}\n"
	}
	var b strings.Builder
	for i := 0; i < len(selectors); i += maxSelectorsPerRule {
		end := i + maxSelectorsPerRule
		if end > len(selectors) {
			end = len(selectors)
		}
		b.WriteString(strings.Join(selectors[i:end], ",\n"))
		b.WriteString(" {\n  display: none !important;\n}\n")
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

// injectBeforeClose inserts content before the first found closing tag,
// or appends if none is found. Tags are tried in order.
func injectBeforeClose(htmlDoc, content []byte, tags ...[]byte) []byte {
	for _, tag := range tags {
		if idx := indexCaseInsensitive(htmlDoc, tag); idx >= 0 {
			return insertAt(htmlDoc, content, idx)
		}
	}
	return append(htmlDoc, content...)
}

// stripBlockedResources uses the HTML tokenizer to walk through the HTML and
// strip elements (script, iframe, object, embed) whose external resource URL
// resolves to a blocked address. Other elements are passed through unchanged —
// element hiding for those is handled by CSS injection only.
func stripBlockedResources(src []byte, sc srcBlockContext) ([]byte, int) {
	if sc.proxy == nil {
		return src, 0
	}

	var buf bytes.Buffer
	buf.Grow(len(src))

	tokenizer := html.NewTokenizer(bytes.NewReader(src))
	stripped := 0

	// Where the text token written last starts in buf, or -1 if something
	// else has been written since. See sealText.
	textStart := -1

	for {
		tt := tokenizer.Next()
		prevStart := textStart
		textStart = -1

		switch tt {
		case html.ErrorToken:
			if tokenizer.Err() == io.EOF {
				return buf.Bytes(), stripped
			}
			buf.Write(tokenizer.Raw())
			return buf.Bytes(), stripped

		case html.StartTagToken:
			tn, hasAttr := tokenizer.TagName()
			tagNameLower := strings.ToLower(string(tn))

			// Save raw bytes before consuming attributes. TagAttr()
			// causes Raw() to return reconstructed HTML with lowercased
			// attribute names, which breaks React hydration.
			rawBytes := copyBytes(tokenizer.Raw())

			urlAttr, blockable := srcBlockableTags[tagNameLower]
			if !blockable || !hasAttr {
				buf.Write(rawBytes)
				continue
			}

			attrs := collectAttrs(tokenizer, hasAttr)
			urlVal, ok := attrs[urlAttr]
			if !ok || urlVal == "" {
				buf.Write(rawBytes)
				continue
			}

			resolved := sc.resolveSrc(urlVal)
			ctx := blocklist.MatchContext{
				PageDomain:   sc.host,
				ResourceType: srcTagResourceType[tagNameLower],
			}
			if !sc.proxy.shouldBlock(sc.clientIP, resolved, ctx) {
				buf.Write(rawBytes)
				continue
			}

			// The element is dropped without a trace: a marker comment would
			// let the page detect ublproxy (SEC-09). The debug log keeps it.
			slog.Debug("elemhide/stripped", "host", sc.host, "tag", tagNameLower, "url", resolved)
			if prevStart >= 0 {
				sealText(&buf, prevStart)
				// Nothing is written for the element, so a second one
				// stripped right after it still follows this text.
				textStart = prevStart
			}
			stripped++
			if !voidElements[tagNameLower] {
				skipUntilClose(tokenizer, tagNameLower)
			}

		case html.TextToken:
			textStart = buf.Len()
			buf.Write(tokenizer.Raw())

		default:
			buf.Write(tokenizer.Raw())
		}
	}
}

// sealText rewrites the text token at buf[start:] before the element after
// it is removed. Without the element, that text and the text after it become
// neighbours, and an unfinished construct at its end would combine with what
// follows: "<" + "img onerror=..." becomes a tag (SEC-05), "&am" + "p;" a
// different character, "\r" + "\n" one line break instead of two. Encoding
// what the token decoded to, with every "&", "<", ">" and CR written as a
// complete reference, leaves nothing open at its end, so the page reads the
// same. An empty comment would also separate them, but SEC-09 rules out
// leaving traces where elements were removed.
func sealText(buf *bytes.Buffer, start int) {
	// Decode as the tokenizer does for text: normalise newlines, then
	// resolve character references.
	raw := string(buf.Bytes()[start:])
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	decoded := htmlpkg.UnescapeString(raw)
	buf.Truncate(start)
	for _, c := range []byte(decoded) {
		switch c {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '>':
			buf.WriteString("&gt;")
		case '\r':
			buf.WriteString("&#13;")
		default:
			buf.WriteByte(c)
		}
	}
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
			if strings.ToLower(string(tn)) == tagName {
				depth++
			}
		case html.EndTagToken:
			tn, _ := tokenizer.TagName()
			if strings.ToLower(string(tn)) == tagName {
				depth--
			}
		}
	}
}

// injectStyleTag inserts the style tag before </head>, </body>, or at
// the end if neither is found. Uses case-insensitive search without
// allocating a full lowercase copy of the HTML.
func injectStyleTag(htmlDoc, styleTag []byte) []byte {
	if idx := indexCaseInsensitive(htmlDoc, []byte("</head>")); idx >= 0 {
		return insertAt(htmlDoc, styleTag, idx)
	}
	if idx := indexCaseInsensitive(htmlDoc, []byte("</body>")); idx >= 0 {
		return insertAt(htmlDoc, styleTag, idx)
	}
	return append(htmlDoc, styleTag...)
}

func insertAt(original, insert []byte, pos int) []byte {
	result := make([]byte, len(original)+len(insert))
	copy(result, original[:pos])
	copy(result[pos:], insert)
	copy(result[pos+len(insert):], original[pos:])
	return result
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
