package main

import "strings"

// htmlTokens holds the classes and IDs found in an HTML document.
// Used to pre-filter CSS selectors before injection — only selectors
// that could match something in the document are injected.
type htmlTokens struct {
	classes map[string]bool
	ids     map[string]bool
}

// selectorMatchesTokens returns true if the CSS selector could match
// something in the document based on the extracted tokens.
//
// For simple selectors (.class, #id, .a.b compound), it checks whether
// the referenced classes/IDs exist in the HTML. For complex selectors
// (combinators, attribute selectors, pseudo-classes, tag-only), it
// returns true unconditionally since we can't pre-evaluate them without
// a full DOM and CSS selector engine.
func selectorMatchesTokens(selector string, tokens htmlTokens) bool {
	// Complex selectors that we can't pre-filter — always include.
	// Combinators: space (descendant), > (child), + (adjacent), ~ (general sibling)
	if strings.ContainsAny(selector, " >+~") {
		return true
	}
	// Attribute selectors
	if strings.ContainsAny(selector, "[]") {
		return true
	}
	// Pseudo-classes/elements
	if strings.Contains(selector, ":") {
		return true
	}

	// Strip leading tag name (e.g. "div.foo" -> ".foo", "aside#bar" -> "#bar")
	// Tags don't have . or # so find the first class/id marker.
	rest := selector
	if dotIdx := strings.IndexByte(rest, '.'); dotIdx >= 0 {
		rest = rest[dotIdx:]
	} else if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		rest = rest[hashIdx:]
	} else {
		// Tag-only selector (e.g. "aside") — always include
		return true
	}

	// ID selector: #foo or tag#foo
	if rest[0] == '#' {
		id := rest[1:]
		return tokens.ids[id]
	}

	// Class selector(s): .foo or .foo.bar.baz
	// Split on '.' — first element is empty (before the leading dot).
	parts := strings.Split(rest, ".")
	for _, part := range parts {
		if part == "" {
			continue
		}
		if !tokens.classes[part] {
			return false
		}
	}
	return true
}
