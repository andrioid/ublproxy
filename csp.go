package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	htmlpkg "html"
	"io"
	"net/http"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Content security policies (CSP) on many sites block inline <script> and
// <style> elements, which is exactly how ublproxy injects element hiding CSS
// and scriptlets. Rather than stripping the policy, ublproxy gives each
// modified response a fresh nonce, puts it on its own tags and adds it to
// every policy that would otherwise block them (SEC-07). Report-only policies
// get the nonce too, so the browser never reports ublproxy's code to the site
// (SEC-08).
//
// Rules for one policy, applied separately to scripts and styles:
//   - The nonce is appended to every existing <kind>-src-elem and <kind>-src
//     directive. Browsers that support -elem use it; older ones fall back to
//     the plain directive.
//   - If <kind>-src is missing but default-src exists, a <kind>-src directive
//     is created from the default-src sources plus the nonce, even when
//     <kind>-src-elem exists, so older browsers that ignore -elem are covered.
//     default-src itself is never widened, and the copy behaves exactly like
//     default-src for everything except elements carrying the nonce.
//   - A directive that already allows inline code ('unsafe-inline' without any
//     valid nonce or hash, or for scripts 'strict-dynamic') is left alone:
//     browsers ignore 'unsafe-inline' once a nonce is present, so adding one
//     would break the site's own inline code.
//   - Directives are copied byte for byte and the nonce is only appended, so
//     nothing the browser ignored (invalid names, malformed sources, non-ASCII
//     whitespace) can turn into something it enforces. 'none' stays too:
//     browsers ignore it once other sources are listed.
//   - Parsing follows CSP3: split on ";", then on ASCII whitespace. Only the
//     first occurrence of a directive counts, and names that aren't
//     ALPHA / DIGIT / "-" are ignored, as in browsers.

const (
	cspHeader           = "Content-Security-Policy"
	cspReportOnlyHeader = "Content-Security-Policy-Report-Only"
)

// newNonce returns a random base64 nonce for a single response.
func newNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// withNonce adds a nonce attribute to a tag ublproxy generated itself, such as
// "<script>…" or "<style>…". An empty nonce or tag is returned unchanged.
func withNonce(tag, nonce string) string {
	if nonce == "" || tag == "" {
		return tag
	}
	i := strings.IndexByte(tag, '>')
	if i < 0 {
		return tag
	}
	return tag[:i] + ` nonce="` + nonce + `"` + tag[i:]
}

// hasPolicyHeaders reports whether the response carries any policy, enforced
// or report-only.
func hasPolicyHeaders(h http.Header) bool {
	return len(h.Values(cspHeader)) > 0 || len(h.Values(cspReportOnlyHeader)) > 0
}

// allowNonceInHeaders rewrites every enforced and report-only policy header.
func allowNonceInHeaders(h http.Header, nonce string) {
	for _, name := range []string{cspHeader, cspReportOnlyHeader} {
		values := h.Values(name)
		for i, v := range values {
			values[i] = allowNonceInHeaderValue(v, nonce)
		}
	}
}

// allowNonceInHeaderValue rewrites a header value, which may hold several
// policies separated by commas.
func allowNonceInHeaderValue(value, nonce string) string {
	policies := strings.Split(value, ",")
	changed := false
	for i, p := range policies {
		policies[i] = strings.TrimSpace(allowNonceInPolicy(p, nonce))
		changed = changed || policies[i] != strings.TrimSpace(p)
	}
	if !changed {
		return value
	}
	return strings.Join(policies, ", ")
}

// asciiWhitespace is CSP's (and HTML's) ASCII whitespace.
const asciiWhitespace = "\t\n\f\r "

func asciiFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(asciiWhitespace, r) })
}

func validDirectiveName(name string) bool {
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return name != ""
}

type cspDirective struct {
	sources []string
	text    string // the directive as the site wrote it, trimmed
	nonce   bool   // append our nonce
}

// allowNonceInPolicy rewrites a single serialized policy so that inline
// scripts and styles carrying nonce are allowed. See the rules above.
func allowNonceInPolicy(policy, nonce string) string {
	var directives []*cspDirective
	first := map[string]*cspDirective{}
	for _, part := range strings.Split(policy, ";") {
		text := strings.Trim(part, asciiWhitespace)
		if text == "" {
			continue
		}
		fields := asciiFields(text)
		d := &cspDirective{sources: fields[1:], text: text}
		directives = append(directives, d)
		name := strings.ToLower(fields[0])
		if _, seen := first[name]; !seen && validDirectiveName(name) {
			first[name] = d
		}
	}

	changed := false
	for _, kind := range []string{"script", "style"} {
		for _, name := range []string{kind + "-src", kind + "-src-elem"} {
			if d := first[name]; d != nil && !allowsInline(d.sources, kind) {
				d.nonce = true
				changed = true
			}
		}
		def := first["default-src"]
		if first[kind+"-src"] == nil && def != nil && !allowsInline(def.sources, kind) {
			text := strings.Join(append([]string{kind + "-src"}, def.sources...), " ")
			directives = append(directives, &cspDirective{text: text, nonce: true})
			changed = true
		}
	}

	if !changed {
		return policy
	}
	parts := make([]string, len(directives))
	for i, d := range directives {
		parts[i] = d.text
		if d.nonce {
			parts[i] += " 'nonce-" + nonce + "'"
		}
	}
	return strings.Join(parts, "; ")
}

// nonceOrHashSource matches a complete, valid CSP nonce or hash source.
// Malformed ones are ignored by browsers and don't disable 'unsafe-inline'.
var nonceOrHashSource = regexp.MustCompile(`^'(?i:nonce|sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'$`)

// allowsInline reports whether a source list already allows inline code of
// the given kind without any nonce.
func allowsInline(sources []string, kind string) bool {
	unsafeInline := false
	for _, s := range sources {
		ls := strings.ToLower(s)
		switch {
		case ls == "'unsafe-inline'":
			unsafeInline = true
		case nonceOrHashSource.MatchString(s):
			return false
		case ls == "'strict-dynamic'" && kind == "script":
			return false
		}
	}
	return unsafeInline
}

// isMetaPolicy reports whether attrs describe <meta http-equiv="Content-Security-Policy">.
// Browsers ignore report-only policies in <meta>, so those are not matched.
func isMetaPolicy(attrs map[string]string) bool {
	return strings.EqualFold(strings.TrimSpace(attrs["http-equiv"]), cspHeader)
}

// mayHaveMetaPolicy is a cheap pre-check before tokenizing. It looks for the
// attribute name, which unlike its value can't be written with entities.
func mayHaveMetaPolicy(body []byte) bool {
	return indexCaseInsensitive(body, []byte("http-equiv")) >= 0
}

// hasMetaPolicy reports whether the document contains a policy <meta> tag.
func hasMetaPolicy(body []byte) bool {
	if !mayHaveMetaPolicy(body) {
		return false
	}
	found := false
	walkMetaTags(body, func(raw []byte, attrs map[string]string) []byte {
		if isMetaPolicy(attrs) {
			found = true
		}
		return nil
	})
	return found
}

// allowNonceInMetaPolicies rewrites the content of every policy <meta> tag.
// Only the value of the first content attribute changes; everything else is
// copied byte for byte.
func allowNonceInMetaPolicies(body []byte, nonce string) []byte {
	if !mayHaveMetaPolicy(body) {
		return body
	}
	return walkMetaTags(body, func(raw []byte, attrs map[string]string) []byte {
		if !isMetaPolicy(attrs) {
			return nil
		}
		// A <meta> policy is a single policy: commas are not separators.
		content := attrs["content"]
		rewritten := allowNonceInPolicy(content, nonce)
		if rewritten == content {
			return nil
		}
		return replaceAttrValue(raw, "content", `"`+htmlpkg.EscapeString(rewritten)+`"`)
	})
}

// walkMetaTags copies body, letting replace substitute a <meta> tag's bytes.
// A nil replacement keeps the original tag.
func walkMetaTags(body []byte, replace func(raw []byte, attrs map[string]string) []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(body))
	tokenizer := html.NewTokenizer(bytes.NewReader(body))
	for {
		tt := tokenizer.Next()
		switch tt {
		case html.ErrorToken:
			if tokenizer.Err() != io.EOF {
				buf.Write(tokenizer.Raw())
			}
			return buf.Bytes()
		case html.StartTagToken, html.SelfClosingTagToken:
			tn, hasAttr := tokenizer.TagName()
			if !strings.EqualFold(string(tn), "meta") || !hasAttr {
				buf.Write(tokenizer.Raw())
				continue
			}
			// Raw() must be copied before TagAttr() rewrites it.
			raw := copyBytes(tokenizer.Raw())
			if r := replace(raw, collectAttrs(tokenizer, hasAttr)); r != nil {
				buf.Write(r)
			} else {
				buf.Write(raw)
			}
		default:
			buf.Write(tokenizer.Raw())
		}
	}
}

// replaceAttrValue replaces the value of the first attribute called name in a
// raw start tag, following the HTML tokenizer's attribute rules. value must be
// already quoted and escaped. Returns nil if the attribute isn't found.
func replaceAttrValue(raw []byte, name, value string) []byte {
	isSpace := func(c byte) bool { return strings.IndexByte(asciiWhitespace, c) >= 0 }
	i := 1 // skip "<"
	for i < len(raw) && !isSpace(raw[i]) && raw[i] != '/' && raw[i] != '>' {
		i++
	}
	for i < len(raw) {
		for i < len(raw) && (isSpace(raw[i]) || raw[i] == '/') {
			i++
		}
		if i >= len(raw) || raw[i] == '>' {
			return nil
		}
		nameStart := i
		i++ // a name may start with "="
		for i < len(raw) && !isSpace(raw[i]) && raw[i] != '/' && raw[i] != '>' && raw[i] != '=' {
			i++
		}
		attrName := strings.ToLower(string(raw[nameStart:i]))
		j := i
		for j < len(raw) && isSpace(raw[j]) {
			j++
		}
		if j >= len(raw) || raw[j] != '=' {
			// No value: insert one right after the name.
			if attrName == name {
				return concatBytes(raw[:i], []byte("="+value), raw[i:])
			}
			continue
		}
		j++
		for j < len(raw) && isSpace(raw[j]) {
			j++
		}
		valStart := j
		if j < len(raw) && (raw[j] == '"' || raw[j] == '\'') {
			q := raw[j]
			j++
			for j < len(raw) && raw[j] != q {
				j++
			}
			if j < len(raw) {
				j++
			}
		} else {
			for j < len(raw) && !isSpace(raw[j]) && raw[j] != '>' {
				j++
			}
		}
		if attrName == name {
			return concatBytes(raw[:valStart], []byte(value), raw[j:])
		}
		i = j
	}
	return nil
}

func concatBytes(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}
