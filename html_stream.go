package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/html"

	"ublproxy/internal/blocklist"
)

// Streaming HTML filtering (#46). A page takes one of three paths:
//
//  1. No rule can edit it (htmlPlan is nil): the caller forwards the
//     original response untouched and streaming.
//  2. An edit is certain before or while the page arrives (a scriptlet,
//     CSS that cannot be pre-checked, a stripped embed, a matched simple
//     selector): edited headers are committed and the edited page streams,
//     flushed whenever the proxy would otherwise wait for the origin.
//  3. Until then, the page is held, because later content could still
//     decide whether it is edited. If it ends unedited, the exact original
//     bytes and headers are forwarded, validators included (INT-02, INT-04).
//     Like the buffering it replaces, the hold has no size bound: any bound
//     would have to give up exact preservation, filtering or the response,
//     and that choice is open (#46).
//
// CSS for simple .class/#id selectors that match before commit goes before
// </head>, as before. A selector that first matches after the head was sent
// gets its own <style> just before the first element that carries its class
// or id, so the element is hidden before it renders. Inside SVG or MathML
// that style waits until the foreign element closes.

// htmlPlan is what the rules can do to one page, fixed before the body is
// read. Personal rules are resolved once per response, so a rule change
// takes effect from the next response (as with buffered filtering).
type htmlPlan struct {
	p            *proxyHandler
	host         string
	clientIP     string
	credID       string
	encoding     string // output Content-Encoding, "" for identity
	strip        bool   // URL rules exist, so embeds may be stripped
	always       []string
	simple       []simpleSelector
	byClass      map[string][]int
	byID         map[string][]int
	scriptletTag string
	headerPolicy bool
	kinds        injectedKinds // what may be injected, for CSP nonces
}

// simpleSelector needs every listed class (or the id) somewhere in the page,
// the same presence test filterSelectors applies to a whole document.
type simpleSelector struct {
	text    string
	id      string
	classes []string
}

func splitSelector(sel string) (simpleSelector, bool) {
	// selectorMatchesTokens includes selectors it cannot pre-check even
	// when the page has no classes or ids at all.
	if selectorMatchesTokens(sel, htmlTokens{}) {
		return simpleSelector{}, false
	}
	rest := sel
	if i := strings.IndexByte(rest, '.'); i >= 0 {
		rest = rest[i:]
	} else if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[i:]
	}
	s := simpleSelector{text: sel}
	if rest[0] == '#' {
		s.id = rest[1:]
		return s, true
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(rest, ".") {
		if part != "" && !seen[part] {
			seen[part] = true
			s.classes = append(s.classes, part)
		}
	}
	return s, true
}

// htmlRules gathers the HTML edits the current rules allow for a host.
func (p *proxyHandler) htmlRules(host, clientIP string) (plan *htmlPlan) {
	baseline := p.getBaselineRules()
	credID := p.credentialForIP(clientIP)
	userRS := p.getUserRules(credID)

	var baselineEH, userEH *blocklist.ElementHiding
	if baseline != nil {
		baselineEH = baseline.ElementHidingForDomain(host)
	}
	if userRS != nil {
		userEH = userRS.ElementHidingForDomain(host)
	}
	plan = &htmlPlan{p: p, host: host, clientIP: clientIP, credID: credID, byClass: map[string][]int{}, byID: map[string][]int{}}
	plan.strip = (baseline != nil && (baseline.HostCount() > 0 || baseline.RuleCount() > 0)) ||
		(userRS != nil && (userRS.HostCount() > 0 || userRS.RuleCount() > 0))
	plan.scriptletTag = buildScriptletTag(
		baseline.ScriptletsForDomainWithExceptions(host, userRS),
		userRS.ScriptletsForDomain(host),
	)
	if baselineEH != nil || userEH != nil {
		pageURL := "https://" + host + "/"
		cosmeticExc := baseline.CosmeticFilterExceptions(pageURL) | userRS.CosmeticFilterExceptions(pageURL)
		for _, sel := range mergeElementHidingSelectors(baselineEH, userEH, userRS, host, cosmeticExc) {
			simple, ok := splitSelector(sel)
			if !ok {
				plan.always = append(plan.always, sel)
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
	}
	plan.kinds = injectedKinds{script: plan.scriptletTag != "", style: len(plan.always)+len(plan.simple) > 0}
	if !plan.strip && !plan.kinds.script && !plan.kinds.style {
		return nil
	}
	return plan
}

// htmlFilteringMayApply reports whether some rule could edit an HTML page on
// host for this client, without looking at any response.
func (p *proxyHandler) htmlFilteringMayApply(host, clientIP string) bool {
	return p.htmlRules(host, clientIP) != nil
}

// planHTML returns nil when the response must be forwarded as it is.
func (p *proxyHandler) planHTML(resp *http.Response, host, clientIP string) *htmlPlan {
	// INT-02: range offsets refer to the upstream representation's exact bytes.
	_, hasContentRange := resp.Header["Content-Range"]
	if resp.StatusCode == http.StatusPartialContent || hasContentRange {
		return nil
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		return nil
	}
	plan := p.htmlRules(host, clientIP)
	if plan == nil {
		return nil
	}
	encoding, acceptable := outputEncoding(resp)
	if !acceptable {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))) {
	case "", "identity", "gzip", "br", "zstd":
	default:
		// Stacked or unknown codings must be forwarded exactly as received.
		slog.Warn("elemhide/skip", "reason", "unsupported encoding", "host", host)
		return nil
	}
	plan.encoding = encoding
	plan.headerPolicy = hasPolicyHeaders(resp.Header)
	return plan
}

// htmlOutput receives a filtered response: its header once, then its body.
type htmlOutput interface {
	io.Writer
	WriteHeader(resp *http.Response)
	Flush() error
}

type responseOutput struct {
	w          http.ResponseWriter
	controller *http.ResponseController
}

func (o responseOutput) Write(b []byte) (int, error)     { return o.w.Write(b) }
func (o responseOutput) WriteHeader(resp *http.Response) { writeResponseHeader(o.w, resp) }
func (o responseOutput) Flush() error                    { return o.controller.Flush() }

type bufferOutput struct{ bytes.Buffer }

func (*bufferOutput) WriteHeader(*http.Response) {}
func (*bufferOutput) Flush() error               { return nil }

type flushWriteCloser interface {
	io.Writer
	Flush() error
	Close() error
}

type identityEncoder struct{ io.Writer }

func (identityEncoder) Flush() error { return nil }
func (identityEncoder) Close() error { return nil }

// newHTMLEncoder uses fast settings suitable for a router, as encodeHTML does.
func newHTMLEncoder(encoding string, w io.Writer) (flushWriteCloser, error) {
	switch encoding {
	case "gzip":
		return gzip.NewWriterLevel(w, gzip.BestSpeed)
	case "br":
		return brotli.NewWriterLevel(w, 1), nil
	case "zstd":
		return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	}
	return identityEncoder{w}, nil
}

func newHTMLDecoder(resp *http.Response, r io.Reader) (io.Reader, func(), error) {
	switch strings.ToLower(strings.TrimSpace(strings.Join(resp.Header.Values("Content-Encoding"), ","))) {
	case "gzip":
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, err
		}
		return gz, func() { gz.Close() }, nil
	case "br":
		return brotli.NewReader(r), func() {}, nil
	case "zstd":
		zr, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, nil, err
		}
		return zr, zr.Close, nil
	}
	return r, func() {}, nil
}

// waitReader calls beforeRead before each read from the origin, which is
// where streaming would otherwise wait: committed output is flushed there.
type waitReader struct {
	source     io.Reader
	beforeRead func() error
}

func (r *waitReader) Read(p []byte) (int, error) {
	if err := r.beforeRead(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}

// errClientGone marks a failed write to the client, distinct from upstream
// and decoding failures.
var errClientGone = errors.New("client write failed")

// filterHTML filters resp into out. It returns handled=false when nothing
// was written and resp (whose Body then replays the original bytes) must be
// forwarded unchanged. With handled=true and an error, the response is
// incomplete and the caller must abort it, never end it cleanly.
func (p *proxyHandler) filterHTML(plan *htmlPlan, resp *http.Response, out htmlOutput, keepOriginal bool) (handled bool, stats elementHidingStats, err error) {
	original := resp.Body
	wire := &recordingReader{source: original}
	originalHeader := resp.Header.Clone()
	f := &htmlFilter{plan: plan, sc: srcBlockContext{scheme: "https", host: plan.host, proxy: p, clientIP: plan.clientIP}}
	f.remaining = make([]int, len(plan.simple))
	for i, s := range plan.simple {
		f.remaining[i] = len(s.classes)
		if s.id != "" {
			f.remaining[i] = 1
		}
	}
	f.seenClass, f.seenID = map[string]bool{}, map[string]bool{}

	var encoder flushWriteCloser
	var clientErr error
	flush := func() error {
		if !f.committed || f.out.Len() == 0 {
			return nil
		}
		if _, err := encoder.Write(f.out.Bytes()); err != nil {
			clientErr = err
			return errClientGone
		}
		f.out.Reset()
		if err := encoder.Flush(); err != nil {
			clientErr = err
			return errClientGone
		}
		if err := out.Flush(); err != nil {
			clientErr = err
			return errClientGone
		}
		return nil
	}
	// Restore the original response so the caller can forward it as is.
	unhandled := func() (bool, elementHidingStats, error) {
		resp.Header = originalHeader
		resp.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(wire.consumed.Bytes()), original), Closer: original}
		return false, elementHidingStats{}, nil
	}
	commit := func() error {
		f.committed = true
		if plan.headerPolicy || f.metaPolicy {
			f.nonce = newNonce()
		}
		f.placeHead()
		if f.metaPolicy && f.nonce != "" && (plan.kinds.script || plan.kinds.style) {
			rewritten := allowNonceInMetaPolicies(f.out.Bytes(), f.nonce, plan.kinds)
			f.out.Reset()
			f.out.Write(rewritten)
		}
		if plan.headerPolicy && f.nonce != "" && (plan.kinds.script || plan.kinds.style) {
			allowNonceInHeaders(resp.Header, f.nonce, plan.kinds)
			slog.Debug("csp/relaxed", "host", plan.host)
		}
		setStreamingRepresentation(resp, plan.encoding)
		if !keepOriginal {
			wire.stop()
		}
		out.WriteHeader(resp)
		var err error
		if encoder, err = newHTMLEncoder(plan.encoding, out); err != nil {
			return err
		}
		if len(f.out.Bytes()) == 0 {
			// Send the header now: the edit is certain and the body may
			// take a while to arrive.
			if err := out.Flush(); err != nil {
				clientErr = err
				return errClientGone
			}
		}
		return flush()
	}
	// fail ends a committed response. A buffered caller has sent nothing
	// yet, so it gets the original back instead (INT-02).
	fail := func(err error) (bool, elementHidingStats, error) {
		if keepOriginal {
			slog.Warn("elemhide/skip", "reason", "read failed", "host", plan.host, "err", err)
			return unhandled()
		}
		return true, f.stats(), err
	}

	source := &waitReader{source: wire, beforeRead: flush}
	decoded, closeDecoder, err := newHTMLDecoder(resp, source)
	if err != nil {
		slog.Warn("elemhide/skip", "reason", "decompression failed", "host", plan.host, "err", err)
		return unhandled()
	}
	defer closeDecoder()
	f.tz = html.NewTokenizer(decoded)

	// A scriptlet or CSS that needs no match makes the edit certain.
	if plan.kinds.script || len(plan.always) > 0 {
		f.edited = true
		if err := commit(); err != nil {
			return fail(err)
		}
	}
	for {
		done := f.step()
		if !f.committed && f.edited {
			if err := commit(); err != nil {
				return fail(err)
			}
		}
		if !done {
			continue
		}
		readErr := f.tz.Err()
		if readErr == errClientGone {
			readErr = clientErr
		}
		if readErr == io.EOF && wire.err != nil {
			// Some decoders end cleanly even though the origin failed.
			readErr = wire.err
		}
		if !f.committed {
			if readErr != io.EOF {
				// Nothing was sent: forward the original so the caller
				// reproduces the origin's own failure, or the corrupt
				// bytes as they are (INT-02).
				slog.Warn("elemhide/skip", "reason", "read failed before any edit", "host", plan.host, "err", readErr)
			}
			return unhandled()
		}
		if readErr != io.EOF {
			return fail(fmt.Errorf("html stream: %w", readErr))
		}
		f.finish()
		if err := flush(); err != nil {
			return fail(clientErr)
		}
		if err := encoder.Close(); err != nil {
			return fail(err)
		}
		f.logHidden()
		slog.Debug("elemhide/applied", "host", plan.host, "hidden", f.hidden, "stripped", f.stripped, "ip", plan.clientIP)
		return true, f.stats(), nil
	}
}

// setStreamingRepresentation describes an edited body of unknown length.
func setStreamingRepresentation(resp *http.Response, encoding string) {
	setHTMLRepresentation(resp, nil, encoding)
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
}

// htmlFilter rewrites one page token by token. Output accumulates in out;
// before commit it is held, after commit it is flushed as input runs dry.
type htmlFilter struct {
	plan *htmlPlan
	tz   *html.Tokenizer
	sc   srcBlockContext
	out  bytes.Buffer

	seenClass, seenID map[string]bool
	remaining         []int
	pending           []string // matched, not yet injected
	injectedSelectors []string
	alwaysPlaced      bool

	committed    bool
	edited       bool
	headDone     bool // the head injection point has been reached
	headPos      int  // where head content goes if reached before commit
	headPlaced   bool
	nonce        string
	metaPolicy   bool
	foreignDepth int
	hidden       int
	stripped     int
}

func (f *htmlFilter) stats() elementHidingStats {
	return elementHidingStats{Modified: f.committed, Hidden: f.hidden, Stripped: f.stripped}
}

// observe records a start tag's classes and id and queues selectors that
// now match. It reports whether any did.
func (f *htmlFilter) observe(attrs map[string]string) bool {
	matched := false
	mark := func(indexes []int) {
		for _, i := range indexes {
			f.remaining[i]--
			if f.remaining[i] == 0 {
				f.pending = append(f.pending, f.plan.simple[i].text)
				matched = true
			}
		}
	}
	for _, c := range strings.Fields(attrs["class"]) {
		if !f.seenClass[c] {
			f.seenClass[c] = true
			mark(f.plan.byClass[c])
		}
	}
	if id := strings.TrimSpace(attrs["id"]); id != "" && !f.seenID[id] {
		f.seenID[id] = true
		mark(f.plan.byID[id])
	}
	return matched
}

func (f *htmlFilter) styleTag(selectors []string) string {
	css := buildElementHidingCSS(selectors)
	if css == "" {
		return ""
	}
	safe := styleCloseRe.ReplaceAllString(css, `<\/style`)
	f.hidden += len(selectors)
	f.injectedSelectors = append(f.injectedSelectors, selectors...)
	return withNonce("<style>"+safe+"</style>", f.nonce)
}

// headContent is the style and scriptlets placed at the head injection point.
func (f *htmlFilter) headContent() string {
	var selectors []string
	if !f.alwaysPlaced {
		selectors = append(selectors, f.plan.always...)
		f.alwaysPlaced = true
	}
	selectors = append(selectors, f.pending...)
	f.pending = nil
	return f.styleTag(selectors) + withNonce(f.plan.scriptletTag, f.nonce)
}

// headPoint is reached at </head>, <body>, </body>, </html> or the end,
// whichever comes first.
func (f *htmlFilter) headPoint() {
	if f.headDone {
		return
	}
	f.headDone = true
	if f.committed {
		f.out.WriteString(f.headContent())
		f.headPlaced = true
		return
	}
	f.headPos = f.out.Len()
}

// placeHead inserts head content that was waiting for commit.
func (f *htmlFilter) placeHead() {
	if !f.headDone || f.headPlaced {
		return
	}
	content := f.headContent()
	held := append([]byte(nil), f.out.Bytes()...)
	f.out.Reset()
	f.out.Write(held[:f.headPos])
	f.out.WriteString(content)
	f.out.Write(held[f.headPos:])
	f.headPlaced = true
}

// emitPending places CSS for late matches before the current element.
func (f *htmlFilter) emitPending() {
	if f.committed && f.headPlaced && f.foreignDepth == 0 && len(f.pending) > 0 {
		f.out.WriteString(f.styleTag(f.pending))
		f.pending = nil
	}
}

func (f *htmlFilter) finish() {
	f.headPoint()
	f.placeHead()
	if len(f.pending) > 0 {
		f.out.WriteString(f.styleTag(f.pending))
		f.pending = nil
	}
}

func (f *htmlFilter) logHidden() {
	if len(f.injectedSelectors) == 0 {
		return
	}
	rule := truncateRule(strings.Join(f.injectedSelectors, ", "), 80)
	f.plan.p.logActivity(ActivityElementHidden, f.plan.host, "", rule, f.plan.clientIP, f.plan.credID)
	logElementHidden(f.plan.host, rule, f.plan.clientIP, f.plan.credID)
}

// step processes one token and reports whether the input has ended (see
// tz.Err for why).
func (f *htmlFilter) step() bool {
	tt := f.tz.Next()
	switch tt {
	case html.ErrorToken:
		f.out.Write(f.tz.Raw())
		return true
	case html.StartTagToken, html.SelfClosingTagToken:
		// Raw before attributes: TagAttr rewrites Raw with lowercased
		// names, which breaks React hydration.
		raw := copyBytes(f.tz.Raw())
		name, hasAttr := f.tz.TagName()
		tag := strings.ToLower(string(name))
		attrs := collectAttrs(f.tz, hasAttr)

		if urlAttr, blockable := srcBlockableTags[tag]; blockable && tt == html.StartTagToken {
			if src := attrs[urlAttr]; src != "" {
				resolved := f.sc.resolveSrc(src)
				ctx := blocklist.MatchContext{PageDomain: f.sc.host, ResourceType: srcTagResourceType[tag]}
				if f.sc.proxy.shouldBlock(f.sc.clientIP, resolved, ctx) {
					// See stripBlockedResources for why an empty comment
					// takes the element's place (SEC-05, SEC-09).
					slog.Debug("elemhide/stripped", "host", f.sc.host, "tag", tag, "url", resolved)
					f.out.WriteString("<!---->")
					f.stripped++
					f.edited = true
					if !voidElements[tag] {
						skipUntilClose(f.tz, tag)
					}
					return false
				}
			}
		}
		if f.observe(attrs) {
			f.edited = true
		}
		if tag == "body" {
			f.headPoint()
		}
		if tag == "meta" && isMetaPolicy(attrs) {
			f.metaPolicy = true
			if f.committed && f.nonce != "" && (f.plan.kinds.script || f.plan.kinds.style) {
				raw = allowNonceInMetaPolicies(raw, f.nonce, f.plan.kinds)
			}
		}
		f.emitPending()
		if (tag == "svg" || tag == "math") && tt == html.StartTagToken {
			f.foreignDepth++
		}
		f.out.Write(raw)
	case html.EndTagToken:
		name, _ := f.tz.TagName()
		tag := strings.ToLower(string(name))
		raw := copyBytes(f.tz.Raw())
		if tag == "head" || tag == "body" || tag == "html" {
			f.headPoint()
		}
		f.out.Write(raw)
		if (tag == "svg" || tag == "math") && f.foreignDepth > 0 {
			f.foreignDepth--
			f.emitPending()
		}
	default:
		f.out.Write(f.tz.Raw())
	}
	return false
}
