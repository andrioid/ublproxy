package main

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

// #61: on two captured React pages, a <style> placed inside the
// server-rendered tree caused hydration errors, while the same CSS at the end
// of <body> did not. So CSS for a match first seen after the head was sent
// goes at the end of <body>, never next to the matching element. Matches
// seen before the head is sent keep their CSS in the head.

var styleNonceRe = regexp.MustCompile(`<style nonce="[^"]+">`)

// tailCSS is the late <style> the filter writes, with its nonce as N.
func tailCSS(selectors ...string) string {
	return `<style nonce="N">` + buildElementHidingCSS(selectors) + `</style>`
}

// A committed response can still have its head and a matching element
// together in the output buffer. Only the match after the read boundary
// should need a trailing style.
func TestHTMLBufferedHead(t *testing.T) {
	const first = `<html><head></head><body><div class="early"></div>`
	const rest = `<div class="early late"></div></body></html>`
	rules := streamRules("example.com##.site", "##.early", "##.late", "##.unused")
	h, body := filterPage(t, rules, http.Header{"Content-Security-Policy": {"style-src 'self'"}}, first, rest)
	nonce := between(h.Get("Content-Security-Policy"), "'nonce-", "'")
	if nonce == "" {
		t.Fatal("missing style nonce")
	}
	want := `<html><head>` + tailCSS(".site", ".early") + `</head><body><div class="early"></div><div class="early late"></div>` + tailCSS(".late") + `</body></html>`
	if got := strings.ReplaceAll(body, nonce, "N"); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

// A reader can return the final bytes and EOF together. The tokenizer
// then finishes without another origin read to flush the buffered head.
type finalHTMLReader struct{ *strings.Reader }

func (r finalHTMLReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if r.Len() == 0 {
		err = io.EOF
	}
	return n, err
}

func TestHTMLBufferedHeadAtTruncatedEnd(t *testing.T) {
	p := newTestProxyHandler()
	p.baselineRules.Store(streamRules("example.com##.site", "example.com##+js(set, adsLoaded, true)", "##.early"))
	const page = `<html><head></head><body><div class="early"></div><textarea>draft`
	resp := cspPage(http.Header{}, page)
	resp.Body = io.NopCloser(finalHTMLReader{strings.NewReader(page)})
	out, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
	head, tail, ok := strings.Cut(string(out), "</head>")
	if !ok || !hidesSelector(head, ".site") || !hidesSelector(head, ".early") || !strings.Contains(head, "adsLoaded") || stats.Hidden != 2 || tail != `<body><div class="early"></div><textarea>draft` {
		t.Fatalf("unexpected head or truncated body: %s (%+v)", out, stats)
	}
}

func TestHTMLLateCSSAtBodyEnd(t *testing.T) {
	// The blocked script commits the edit. Supply the body separately
	// so the head drains before any of the matches arrive.
	const head = `<html><head><script src="https://ads.example.net/a.js"></script></head><body>`
	const strippedHead = `<html><head><!----></head><body>`
	cases := []struct {
		name, body, want string
	}{
		{"nested app",
			`<div id="app"><main><div class="late">ad</div><p>after</p></main></div></body></html>`,
			`<div id="app"><main><div class="late">ad</div><p>after</p></main></div>` + tailCSS(".late") + `</body></html>`},
		{"several late matches share one style",
			`<div id="app"><div class="late">a</div><p id="late-id">b</p></div></body></html>`,
			`<div id="app"><div class="late">a</div><p id="late-id">b</p></div>` + tailCSS(".late", "#late-id") + `</body></html>`},
		{"match inside svg",
			`<div id="app"><svg><g class="late"></g></svg><p>x</p></div></body></html>`,
			`<div id="app"><svg><g class="late"></g></svg><p>x</p></div>` + tailCSS(".late") + `</body></html>`},
		{"match in template, then live",
			`<div id="app"><template><div class="late">t</div></template><div class="late">ad</div></div></body></html>`,
			`<div id="app"><template><div class="late">t</div></template><div class="late">ad</div></div>` + tailCSS(".late") + `</body></html>`},
		// The match comes first, so the end tags inside the template and
		// the SVG are where its CSS would go without the depth checks.
		{"body end tag inside template",
			`<div id="app"><div class="late">ad</div><template></body></html></template><p>x</p></div></body></html>`,
			`<div id="app"><div class="late">ad</div><template></body></html></template><p>x</p></div>` + tailCSS(".late") + `</body></html>`},
		{"body end tag inside svg",
			`<div id="app"><div class="late">ad</div><svg></body></html></svg><p>x</p></div></body></html>`,
			`<div id="app"><div class="late">ad</div><svg></body></html></svg><p>x</p></div>` + tailCSS(".late") + `</body></html>`},
		{"body end tag inside math",
			`<div id="app"><div class="late">ad</div><math></body></math><p>x</p></div></body></html>`,
			`<div id="app"><div class="late">ad</div><math></body></math><p>x</p></div>` + tailCSS(".late") + `</body></html>`},
		{"body end tag inside textarea",
			`<div id="app"><div class="late">ad</div><textarea></body></textarea><p>x</p></div></body></html>`,
			`<div id="app"><div class="late">ad</div><textarea></body></textarea><p>x</p></div>` + tailCSS(".late") + `</body></html>`},
		{"no body end tag",
			`<div id="app"><div class="late">ad</div></div></html>`,
			`<div id="app"><div class="late">ad</div></div>` + tailCSS(".late") + `</html>`},
		{"page ends without end tags",
			`<div id="app"><div class="late">ad</div></div>`,
			`<div id="app"><div class="late">ad</div></div>` + tailCSS(".late")},
		{"match after the body end tag",
			`<div id="app"><div class="late">ad</div></div></body><p id="late-id">x</p></html>`,
			`<div id="app"><div class="late">ad</div></div>` + tailCSS(".late") + `</body><p id="late-id">x</p>` + tailCSS("#late-id") + `</html>`},
		// Known limitation: the browser puts the style inside the <p> the
		// page left open, as it would any content before </body>.
		{"omitted p end tag",
			`<div id="app"><div class="late">ad</div></div><p>open</body></html>`,
			`<div id="app"><div class="late">ad</div></div><p>open` + tailCSS(".late") + `</body></html>`},
		{"no late match",
			`<div id="app"><p>x</p></div></body></html>`,
			`<div id="app"><p>x</p></div></body></html>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, body := filterPage(t, streamRules("||ads.example.net^", "##.late", "###late-id"), http.Header{"Content-Security-Policy": {"style-src 'self'"}}, head, c.body)
			got := styleNonceRe.ReplaceAllString(body, `<style nonce="N">`)
			if want := strippedHead + c.want; got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// At the end of a page that stops inside markup, appended CSS would not
// become a <style> element: it would be text in a <textarea> or script,
// part of a comment, an attribute, inert template content or foreign
// content. The filter then injects nothing there, adds no markup to close
// what the page left open, and reports no hidden selectors.
func TestHTMLLateCSSUnsafeEnd(t *testing.T) {
	const head = `<html><head><script src="https://ads.example.net/a.js"></script></head><body>`
	const ad = `<div class="late">ad</div>`
	for _, end := range []string{
		`<textarea>draft`,
		`<title>t`,
		`<script>var a = 1`,
		`<script/>var a = 1`,
		`<style>p{}`,
		`<xmp>x`,
		`<noscript>x`,
		`<noembed>x`,
		`<noframes>x`,
		`<iframe>x`,
		`<plaintext>x</plaintext></body></html>`,
		`<template><p>t`,
		`<svg><g>`,
		`<math><mi>x`,
		`<!-- open comment`,
		`<!-- open comment >`,
		`<!DOCTYPE html`,
		`<div class="x`,
		`<p title='x`,
		`</div`,
	} {
		t.Run(end, func(t *testing.T) {
			p := &proxyHandler{sessions: newSessionMap()}
			p.baselineRules.Store(streamRules("||ads.example.net^", "##.late"))
			resp := cspPage(http.Header{"Content-Security-Policy": {"style-src 'self'"}}, "")
			resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(head), strings.NewReader(ad+end)))
			out, stats := p.applyElementHiding(resp, "example.com", "127.0.0.1")
			want := `<html><head><!----></head><body><div class="late">ad</div>` + end
			if string(out) != want {
				t.Errorf("got  %s\nwant %s", out, want)
			}
			if stats.Hidden != 0 || stats.Stripped != 1 || !stats.Modified {
				t.Errorf("stats %+v, want 1 stripped and nothing hidden", stats)
			}
		})
	}
	// Ends that leave nothing open still get the CSS.
	for _, end := range []string{`<textarea>x</textarea>`, `<!-- c -->`, `<!-->`, `<!-- c --!>`, `<template></template>`, `<svg></svg>`, `<p>a &am`, `x <`} {
		t.Run("closed "+end, func(t *testing.T) {
			_, body := filterPage(t, streamRules("||ads.example.net^", "##.late"), http.Header{}, head, ad+end)
			if !strings.HasSuffix(body, end+`<style>`+buildElementHidingCSS([]string{".late"})+`</style>`) {
				t.Errorf("CSS missing at the end: %s", body)
			}
		})
	}
}

// Matches seen before the head is sent keep their CSS in the head, so only
// late matches move.
func TestHTMLLateCSSKeepsHeadCSS(t *testing.T) {
	_, body := filterPage(t, streamRules("##.early", "##.late"), http.Header{},
		`<html><head><title>t</title></head><body><div class="early">ad</div></body></html>`)
	want := `<html><head><title>t</title><style>` + buildElementHidingCSS([]string{".early"}) + `</style></head><body><div class="early">ad</div></body></html>`
	if body != want {
		t.Errorf("got  %s\nwant %s", body, want)
	}
}

// Streaming (#46) is unchanged: the late element reaches the client before
// the origin sends the rest, and its CSS follows with </body>.
func TestHTMLStreamLateCSSAtBodyEnd(t *testing.T) {
	for _, tc := range transparencyMatrix() {
		for _, encoding := range []string{"identity", "gzip"} {
			t.Run(tc.subtestN+"/"+encoding, func(t *testing.T) {
				t.Parallel()
				origin := &streamOrigin{encoding: encoding, headers: htmlHeaders("Content-Security-Policy", "style-src 'self'"),
					// Force the head through the encoder even if both parts of
					// this first write arrive in one decoded read.
					first: streamFirst + "</head><body>" + strings.Repeat(" ", drainSize) + `<div id="app"><div class="late-ad">x</div>`,
					rest:  `<p>rest</p></div></body></html>`}
				release := origin.holdTail()
				defer release()
				env := startInterceptedEnv(t, tc.mode, tc.upH2, origin.handler(t), streamRules("example.com##+js(set, adsLoaded, true)", "##.late-ad"))
				resp, ok := waitHeader(t, openProxied(t, env, tc, browserRequest(t, "example.com", "/")), streamGuard)
				if !ok {
					t.Fatal("no early response")
				}
				pump := pumpBody(t, resp)
				if !pump.waitFor(`<div class="late-ad">x</div>`, streamGuard) {
					t.Fatalf("late element held back: %q", pump.buf.String())
				}
				if strings.Contains(pump.buf.String(), ".late-ad {") {
					t.Errorf("late CSS sent before the end of the body: %q", pump.buf.String())
				}
				release()
				body, err := pump.finish(4 * time.Second)
				if err != nil {
					t.Fatal(err)
				}
				nonce := between(resp.Header.Get("Content-Security-Policy"), "'nonce-", "'")
				if nonce == "" {
					t.Fatalf("style-src not relaxed: %q", resp.Header.Get("Content-Security-Policy"))
				}
				want := `<div class="late-ad">x</div><p>rest</p></div><style nonce="` + nonce + `">` + buildElementHidingCSS([]string{".late-ad"}) + `</style></body></html>`
				if !strings.HasSuffix(body, want) {
					t.Errorf("body %q\nwant suffix %q", body, want)
				}
			})
		}
	}
}

func TestHTMLUnsafeEndPendingHead(t *testing.T) {
	rules := streamRules("example.com##.early", "example.com##+js(set, adsLoaded, true)")
	for _, page := range []string{"<html><head><title>article", "<textarea>draft", "<html><head><!-- unfinished", "<div title=\"unfinished"} {
		_, got := filterPage(t, rules, http.Header{}, page)
		if got != page {
			t.Errorf("appended content to %q", page)
		}
	}
	// A later unsafe ending must leave already placed head content intact.
	_, got := filterPage(t, rules, http.Header{}, "<html><head></head><body><textarea>draft")
	head, tail, ok := strings.Cut(got, "</head>")
	if !ok || !strings.Contains(head, "adsLoaded") || !hidesSelector(head, ".early") || tail != "<body><textarea>draft" {
		t.Error("lost head content or changed unfinished body")
	}
}

func TestHTMLBufferedHeadFallbackAfterFlush(t *testing.T) {
	// The last origin read can flush all text before the tokenizer reports EOF.
	const fragment = "<p>text</p>"
	_, body := filterPage(t, streamRules("example.com##.site"), http.Header{}, fragment)
	if want := fragment + "<style>" + buildElementHidingCSS([]string{".site"}) + "</style>"; body != want {
		t.Errorf("got %q, want %q", body, want)
	}
}
