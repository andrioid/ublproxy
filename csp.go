package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	htmlpkg "html"
	"io"
	"net/http"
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
//   - The nonce goes into every existing <kind>-src-elem and <kind>-src
//     directive. Browsers that support -elem use it; older ones fall back to
//     the plain directive.
//   - If neither exists but default-src does, a <kind>-src directive is created
//     from the default-src sources plus the nonce. default-src itself is never
//     widened, so other resource types stay as restricted as before.
//   - A directive that already allows inline code ('unsafe-inline' without any
//     nonce or hash, or for scripts 'strict-dynamic') is left alone: browsers
//     ignore 'unsafe-inline' once a nonce is present, so adding one would break
//     the site's own inline code.
//   - 'none' is dropped when adding the nonce, since it must stand alone.
//   - Only the first occurrence of a directive counts, as in browsers.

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

type cspDirective struct {
	name    string // lowercased
	sources []string
	raw     string // trimmed original text, used when the directive is untouched
}

// allowNonceInPolicy rewrites a single serialized policy so that inline
// scripts and styles carrying nonce are allowed. See the rules above.
func allowNonceInPolicy(policy, nonce string) string {
	var directives []*cspDirective
	first := map[string]*cspDirective{}
	for _, part := range strings.Split(policy, ";") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		d := &cspDirective{name: strings.ToLower(fields[0]), sources: fields[1:], raw: strings.Join(fields, " ")}
		directives = append(directives, d)
		if _, seen := first[d.name]; !seen {
			first[d.name] = d
		}
	}

	nonceSource := "'nonce-" + nonce + "'"
	changed := map[*cspDirective]bool{}
	for _, kind := range []string{"script", "style"} {
		var targets []*cspDirective
		for _, name := range []string{kind + "-src", kind + "-src-elem"} {
			if d := first[name]; d != nil {
				targets = append(targets, d)
			}
		}
		if len(targets) == 0 {
			def := first["default-src"]
			if def == nil || allowsInline(def.sources, kind) {
				continue
			}
			d := &cspDirective{name: kind + "-src", sources: append([]string{}, def.sources...)}
			d.raw = d.name
			directives = append(directives, d)
			targets = append(targets, d)
		}
		for _, d := range targets {
			if allowsInline(d.sources, kind) {
				continue
			}
			sources := d.sources[:0:0]
			for _, s := range d.sources {
				if !strings.EqualFold(s, "'none'") {
					sources = append(sources, s)
				}
			}
			d.sources = append(sources, nonceSource)
			changed[d] = true
		}
	}

	if len(changed) == 0 {
		return policy
	}
	parts := make([]string, len(directives))
	for i, d := range directives {
		if !changed[d] {
			parts[i] = d.raw
			continue
		}
		// Keep the directive name as the site wrote it.
		name := strings.Fields(d.raw)[0]
		parts[i] = name + " " + strings.Join(d.sources, " ")
	}
	return strings.Join(parts, "; ")
}

// allowsInline reports whether a source list already allows inline code of
// the given kind without any nonce.
func allowsInline(sources []string, kind string) bool {
	unsafeInline := false
	for _, s := range sources {
		ls := strings.ToLower(s)
		switch {
		case ls == "'unsafe-inline'":
			unsafeInline = true
		case strings.HasPrefix(ls, "'nonce-"), strings.HasPrefix(ls, "'sha256-"),
			strings.HasPrefix(ls, "'sha384-"), strings.HasPrefix(ls, "'sha512-"):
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

// hasMetaPolicy reports whether the document contains a policy <meta> tag.
func hasMetaPolicy(body []byte) bool {
	if indexCaseInsensitive(body, []byte("content-security-policy")) < 0 {
		return false
	}
	found := false
	walkMetaTags(body, func(attrs map[string]string) []byte {
		if isMetaPolicy(attrs) {
			found = true
		}
		return nil
	})
	return found
}

// allowNonceInMetaPolicies rewrites the content of every policy <meta> tag.
// Other markup is copied byte for byte.
func allowNonceInMetaPolicies(body []byte, nonce string) []byte {
	if indexCaseInsensitive(body, []byte("content-security-policy")) < 0 {
		return body
	}
	return walkMetaTags(body, func(attrs map[string]string) []byte {
		if !isMetaPolicy(attrs) {
			return nil
		}
		content := allowNonceInHeaderValue(attrs["content"], nonce)
		return []byte(`<meta http-equiv="` + htmlpkg.EscapeString(attrs["http-equiv"]) +
			`" content="` + htmlpkg.EscapeString(content) + `">`)
	})
}

// walkMetaTags copies body, letting replace substitute a <meta> tag's bytes.
// A nil replacement keeps the original tag.
func walkMetaTags(body []byte, replace func(attrs map[string]string) []byte) []byte {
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
			if r := replace(collectAttrs(tokenizer, hasAttr)); r != nil {
				buf.Write(r)
			} else {
				buf.Write(raw)
			}
		default:
			buf.Write(tokenizer.Raw())
		}
	}
}
