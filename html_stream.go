package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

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
//     site CSS, complex generic CSS, a stripped embed, a matched simple
//     selector): edited headers are committed and the edited page streams,
//     flushed whenever the proxy would otherwise wait for the origin.
//  3. Until then, the page is held, because later content could still
//     decide whether it is edited. If it ends unedited, the exact original
//     bytes and headers are forwarded, validators included (INT-02, INT-04).
//     Like the buffering it replaces, the hold has no hard ceiling (deferred
//     by the #46 memory decision): any bound would have to give up exact
//     preservation, filtering or the response.
//
// Include simple generic matches in the head until its output buffer
// drains to the encoder. Selectors that first match after the head was sent
// share one <style> at the end of the body (#61): just before the first
// </body> or </html> outside <template>, SVG and MathML, or at the end of the
// page. On two captured React pages (#61), a <style> inside the rendered tree
// caused hydration errors and the same CSS at the end of the body did not;
// that is evidence for those pages, not a guarantee for every framework or
// version. The cost: an element matched late renders until the end of the
// body arrives, so on a slow or long-streaming page a late generic ad can
// show and shift the layout for that long. Site CSS is in the head from the
// start and is unaffected. The style lands inside any element the page leaves
// open before </body> (an omitted </p>, say), and it becomes the body's last
// child, so site CSS or script relying on body > :last-child sees it. A page
// that ends inside markup (an unclosed textarea, script, comment, tag,
// template or SVG) gets no CSS or head content at its end, since appended
// markup would not become an element there. A match inside a <template>
// still counts, because script may clone it into the page. Head content is
// never placed inside a template.
//
// Memory (#46 decision): a held page costs its wire bytes (for exact replay)
// plus its filtered output, so residual memory grows with the size of
// undecided pages and with how many are in flight. Per-tag work allocates
// nothing that grows with the page, and only class and id values some
// selector names are tracked, as token numbers rather than page strings.

// htmlPlan is what the rules can do to one page, fixed before the body is
// read. Personal rules are resolved once per response, so a rule change
// takes effect from the next response (as with buffered filtering).
type htmlPlan struct {
	recovering bool
	p          *proxyHandler
	host       string
	clientIP   string
	credID     string
	encoding   string // output Content-Encoding, "" for identity
	strip      bool   // URL rules exist, so embeds may be stripped
	// always holds site selectors and complex generic selectors in order;
	// segments hold the rest (see planSegment).
	always       []string
	segments     []planSegment
	selectors    int // simple selectors the segments still apply
	maskWork     int // selector comparisons spent applying exceptions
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

	plan = &htmlPlan{p: p, host: host, clientIP: clientIP, credID: credID}
	plan.strip = (baseline != nil && (baseline.HostCount() > 0 || baseline.RuleCount() > 0)) ||
		(userRS != nil && (userRS.HostCount() > 0 || userRS.RuleCount() > 0))
	plan.scriptletTag = buildScriptletTag(
		baseline.ScriptletsForDomainWithExceptions(host, userRS),
		userRS.ScriptletsForDomain(host),
	)
	if baseline.HasElementHiding() || userRS.HasElementHiding() {
		pageURL := "https://" + host + "/"
		cosmeticExc := baseline.CosmeticFilterExceptions(pageURL) | userRS.CosmeticFilterExceptions(pageURL)
		// SEC-09: a pause should not change caching or trigger a refetch
		// unless a selector survives site and personal exceptions. Resolve
		// the usual CSS plan before suppressing it, without reading the body.
		plan.addElementHiding(baseline, userRS, cosmeticExc)
		if len(plan.always)+plan.selectors > 0 && p.api != nil && p.api.recovery.active(credID, host) {
			plan.recovering = true
			plan.always, plan.segments, plan.selectors = nil, nil, 0
		}
	}
	plan.kinds = injectedKinds{script: plan.scriptletTag != "", style: len(plan.always)+plan.selectors > 0}
	if !plan.strip && !plan.kinds.script && !plan.kinds.style && !plan.recovering {
		return nil
	}
	return plan
}

// Include site CSS even when the initial markup lacks its classes or IDs.
// The browser will apply it to later insertions without a mutation observer.
// Generic lists can be much larger, so keep their simple selectors indexed.
// addElementHiding adds the selectors mergeElementHidingSelectors would,
// in its order. Generic selectors come from each rule set's derived index,
// which the site's exceptions only mask; the site's own selectors and
// exceptions are selected from the rule sets' site lookups for this
// response, and nothing about the site is kept. User #@# exceptions remove
// baseline selectors; baseline exceptions never remove personal ones
// (RULE-04).
func (plan *htmlPlan) addElementHiding(baseline, userRS *blocklist.RuleSet, exc blocklist.CosmeticFilter) {
	if exc&blocklist.CosmeticElemHide != 0 {
		return
	}
	generic, specific := exc&blocklist.CosmeticGenericHide == 0, exc&blocklist.CosmeticSpecificHide == 0
	userSite := userRS.ElementHidingForSite(plan.host)
	if baseline.HasElementHiding() {
		site := baseline.ElementHidingForSite(plan.host)
		if generic {
			plan.addDerived(ruleSelectors(baseline), site.Excepted, userSite.Excepted)
		}
		if specific {
			plan.addSiteSelectors(site, selectorSet(userSite.Excepted))
		}
	}
	if userRS.HasElementHiding() {
		if generic {
			plan.addDerived(ruleSelectors(userRS), userSite.Excepted)
		}
		if specific {
			plan.addSiteSelectors(userSite, selectors{})
		}
	}
}

// A rule with only exclusions applies almost everywhere. Keep its usual
// token check while retaining $specifichide and #@# semantics.
func (plan *htmlPlan) addSiteSelectors(site blocklist.SiteElementHiding, excepted selectors) {
	for i, sel := range site.Specific {
		if excepted.has(sel) {
			continue
		}
		if site.ExcludeOnly[i] {
			plan.addSelector(sel)
		} else {
			plan.always = append(plan.always, sel)
		}
	}
}

// bodyless reports whether a response cannot have content, whatever its
// Content-Type says (RFC 9110 sections 6.4.1 and 15.3.6). Editing one would
// give it a body and new metadata; for a 304, metadata that replaces the
// browser's stored header (RFC 9111 section 4.3.4).
func bodyless(resp *http.Response) bool {
	switch {
	case resp.StatusCode >= 100 && resp.StatusCode < 200, resp.StatusCode == http.StatusNoContent,
		resp.StatusCode == http.StatusResetContent, resp.StatusCode == http.StatusNotModified:
		return true
	}
	return resp.Request != nil && resp.Request.Method == http.MethodHead
}

// htmlFilteringMayApply reports whether some rule could edit an HTML page on
// host for this client, without looking at any response.
func (p *proxyHandler) htmlFilteringMayApply(host, clientIP string) bool {
	return p.htmlRules(host, clientIP) != nil
}

// planHTML returns nil when the response must be forwarded as it is.
func (p *proxyHandler) planHTML(resp *http.Response, host, clientIP string) *htmlPlan {
	if bodyless(resp) {
		return nil
	}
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
	// Keep the plan for 304 refetches even if hiding was the only edit.
	// Avoid reusing a temporarily revealed page after undo or expiry.
	if plan.recovering {
		protectRecoveryCache(resp.Header)
		if !plan.strip && !plan.kinds.script {
			return nil
		}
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

// Compressor state is most of a committed stream's memory, so encoders of
// completed responses are reused.
var gzipEncoders, brotliEncoders, zstdEncoders sync.Pool

// newHTMLEncoder uses fast settings suitable for a router.
func newHTMLEncoder(encoding string, w io.Writer) (flushWriteCloser, error) {
	switch encoding {
	case "gzip":
		if e, ok := gzipEncoders.Get().(*gzip.Writer); ok {
			e.Reset(w)
			return e, nil
		}
		return gzip.NewWriterLevel(w, gzip.BestSpeed)
	case "br":
		if e, ok := brotliEncoders.Get().(*brotli.Writer); ok {
			e.Reset(w)
			return e, nil
		}
		return brotli.NewWriterLevel(w, 1), nil
	case "zstd":
		if e, ok := zstdEncoders.Get().(*zstd.Encoder); ok {
			e.Reset(w)
			return e, nil
		}
		return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	}
	return identityEncoder{w}, nil
}

// releaseHTMLEncoder keeps a closed encoder for reuse, detached from the
// response. Encoders of failed responses are dropped instead.
func releaseHTMLEncoder(encoding string, e flushWriteCloser) {
	switch e := e.(type) {
	case *gzip.Writer:
		e.Reset(io.Discard)
		gzipEncoders.Put(e)
	case *brotli.Writer:
		e.Reset(io.Discard)
		brotliEncoders.Put(e)
	case *zstd.Encoder:
		e.Reset(io.Discard)
		zstdEncoders.Put(e)
	}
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
	f := newHTMLFilter(plan)
	f.sc = srcBlockContext{scheme: "https", host: plan.host, proxy: p, clientIP: plan.clientIP}

	var encoder flushWriteCloser
	var clientErr error
	unflushed := false // the encoder holds output the client has not got
	// drain hands committed output to the encoder without a network flush,
	// so one large decoded read never accumulates in memory.
	drain := func() error {
		// The head may still be in this buffer after the headers were
		// committed. Include matches seen without another origin read.
		f.placeHead()
		if err := f.out.WriteEdited(encoder, f.edits); err != nil {
			clientErr = err
			return errClientGone
		}
		f.edits = nil
		f.out.Reset()
		unflushed = true
		return nil
	}
	flush := func() error {
		if !f.committed {
			return nil
		}
		if f.out.Len() > 0 || len(f.edits) > 0 {
			if err := drain(); err != nil {
				return err
			}
		}
		if !unflushed {
			return nil
		}
		unflushed = false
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
		resp.Body = &replayBody{Reader: io.MultiReader(wire.consumed.Reader(), original), Closer: original}
		return false, elementHidingStats{}, nil
	}
	commit := func() error {
		f.committed = true
		// Only pages with a policy get a nonce, and policies change only for
		// the kinds that may be injected (SEC-07): a style nonce is reserved
		// while CSS may still match. A policy <meta> that arrives after
		// commit gets one then (see step).
		if (plan.headerPolicy || len(f.metaSpans) > 0) && (plan.kinds.script || plan.kinds.style) {
			f.nonce = newNonce()
		}
		f.allowNonceInHeldMeta()
		if plan.headerPolicy && f.nonce != "" {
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
		if f.out.Len() == 0 {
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
		if f.committed && f.out.Len() >= drainSize {
			if err := drain(); err != nil {
				return fail(clientErr)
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
		releaseHTMLEncoder(plan.encoding, encoder)
		f.logHidden()
		slog.Debug("elemhide/applied", "host", plan.host, "hidden", f.hidden, "stripped", f.stripped, "ip", plan.clientIP)
		return true, f.stats(), nil
	}
}

// drainSize bounds committed output waiting for the next flush; it fits in
// what chunkBuffer.Reset keeps, so streaming reuses one buffer.
const drainSize = keepChunks / 2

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
	out  chunkBuffer
	// edits apply to buffered output when it drains to the encoder,
	// so the held page is never copied or moved to change it.
	edits []bufferEdit

	seen              []bool  // per plan token: already seen on this page
	remaining         []int32 // per simple selector: tokens still missing
	offsets           []segmentOffsets
	pending           []string // matched, not yet injected
	injectedSelectors []string
	alwaysPlaced      bool

	committed     bool
	edited        bool
	headDone      bool // the head injection point has been reached
	headPos       int  // insertion offset in the current output buffer
	headPlaced    bool
	nonce         string
	metaSpans     []span // policy <meta> tags in held output
	foreignDepth  int
	templateDepth int
	skip          string // a stripped element whose content is still to skip
	rawText       string // an open element whose content the tokenizer reads as text
	openEnd       bool   // the last token is a tag, comment or doctype cut off by the end
	raw           []byte // the current tag, copied before attributes are read
	hidden        int
	stripped      int
}

type span struct{ start, end int }

// segmentOffsets place a plan segment's tokens and selectors in seen and
// remaining.
type segmentOffsets struct{ token, simple int }

func newHTMLFilter(plan *htmlPlan) *htmlFilter {
	f := &htmlFilter{plan: plan}
	var tokens, simple int
	for _, seg := range plan.segments {
		if seg.owned {
			seg.idx.finish()
		}
		f.offsets = append(f.offsets, segmentOffsets{token: tokens, simple: simple})
		tokens += seg.idx.tokens()
		simple += len(seg.idx.simple)
	}
	f.seen, f.remaining = make([]bool, tokens), make([]int32, simple)
	for k, seg := range plan.segments {
		r := f.remaining[f.offsets[k].simple:]
		for i, s := range seg.idx.simple {
			r[i] = s.need
		}
		for _, i := range seg.excluded {
			r[i] = -1 // never reaches 0
		}
	}
	return f
}

func (f *htmlFilter) stats() elementHidingStats {
	return elementHidingStats{Modified: f.committed, Hidden: f.hidden, Stripped: f.stripped}
}

// observe records a start tag's class and id values and queues selectors
// that now match. It reports whether any did. Values no selector names are
// looked up and forgotten, so tracking never grows with the page.
func (f *htmlFilter) observe(class, id []byte) bool {
	matched := false
	// Segments in plan order for each token, as one merged list would be.
	mark := func(field []byte, isID bool) {
		for k, seg := range f.plan.segments {
			tokens := seg.idx.classTok
			if isID {
				tokens = seg.idx.idTok
			}
			n, ok := tokens[string(field)]
			off := f.offsets[k]
			if !ok || f.seen[off.token+int(n)] {
				continue
			}
			f.seen[off.token+int(n)] = true
			for _, i := range seg.idx.selectorsFor(n) {
				f.remaining[off.simple+int(i)]--
				if f.remaining[off.simple+int(i)] == 0 {
					f.pending = append(f.pending, seg.idx.simple[i].text)
					matched = true
				}
			}
		}
	}
	for rest := class; len(rest) > 0; {
		var field []byte
		field, rest = nextField(rest)
		if len(field) > 0 {
			mark(field, false)
		}
	}
	if id = bytes.TrimSpace(id); len(id) > 0 {
		mark(id, true)
	}
	return matched
}

// nextField splits b like strings.Fields, without allocating.
func nextField(b []byte) (field, rest []byte) {
	isSpace := func(b []byte) (bool, int) {
		if b[0] < utf8.RuneSelf {
			return unicode.IsSpace(rune(b[0])), 1
		}
		r, size := utf8.DecodeRune(b)
		return unicode.IsSpace(r), size
	}
	for len(b) > 0 {
		space, size := isSpace(b)
		if !space {
			break
		}
		b = b[size:]
	}
	i := 0
	for i < len(b) {
		space, size := isSpace(b[i:])
		if space {
			break
		}
		i += size
	}
	return b[:i], b[i:]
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
	f.headPos = f.out.Len()
}

// placeHead inserts the head content once, before its buffer is written.
func (f *htmlFilter) placeHead() {
	if !f.headDone || f.headPlaced {
		return
	}
	f.addEdit(bufferEdit{f.headPos, f.headPos, f.headContent()})
	f.headPlaced = true
}

// addEdit keeps edits sorted by position; an insertion goes before a
// replacement that starts at the same place.
func (f *htmlFilter) addEdit(e bufferEdit) {
	i := sort.Search(len(f.edits), func(i int) bool {
		o := f.edits[i]
		return o.start > e.start || (o.start == e.start && e.start == e.end)
	})
	f.edits = slices.Insert(f.edits, i, e)
}

// allowNonceInHeldMeta rewrites the policy <meta> tags held before commit.
func (f *htmlFilter) allowNonceInHeldMeta() {
	if f.nonce != "" {
		for _, sp := range f.metaSpans {
			tag := f.out.Range(sp.start, sp.end)
			if rewritten := allowNonceInMetaPolicies(tag, f.nonce, f.plan.kinds); !bytes.Equal(rewritten, tag) {
				f.addEdit(bufferEdit{sp.start, sp.end, string(rewritten)})
			}
		}
	}
	f.metaSpans = nil
}

// emitTail places CSS for late matches at the end of the body (#61).
func (f *htmlFilter) emitTail() {
	if f.committed && f.headPlaced && f.foreignDepth == 0 && f.templateDepth == 0 && len(f.pending) > 0 {
		f.out.WriteString(f.styleTag(f.pending))
		f.pending = nil
	}
}

func (f *htmlFilter) finish() {
	if !f.safeAtEnd() {
		// An earlier head position is still safe even when the final
		// read returned data and EOF without an intervening flush.
		f.placeHead()
		// Anything appended here would be text, a comment, an attribute,
		// inert template content or foreign content rather than a new
		// element, and closing what the page left open would change its
		// markup. So nothing is injected, and nothing is counted as hidden.
		if !f.headDone || len(f.pending) > 0 {
			slog.Debug("elemhide/skip", "reason", "page ends inside markup", "host", f.plan.host)
		}
		f.headDone, f.headPlaced, f.pending = true, true, nil
		return
	}
	f.headPoint()
	f.placeHead()
	if len(f.pending) > 0 {
		f.out.WriteString(f.styleTag(f.pending))
		f.pending = nil
	}
}

// safeAtEnd reports whether markup appended at the end of the page would be
// parsed as new elements in the body.
func (f *htmlFilter) safeAtEnd() bool {
	return f.rawText == "" && f.foreignDepth == 0 && f.templateDepth == 0 && !f.openEnd
}

// rawTextTags are the elements whose content the tokenizer, like a browser
// with scripting enabled, reads as text up to their own end tag.
var rawTextTags = map[string]bool{
	"iframe": true, "noembed": true, "noframes": true, "noscript": true, "plaintext": true,
	"script": true, "style": true, "textarea": true, "title": true, "xmp": true,
}

// commentClosed reports whether a comment token is terminated. "<!--"
// comments end at "-->" or "--!>" ("<!-->" and "<!--->" included); bogus
// comments such as "<?x" or "</ x" end at ">".
func commentClosed(raw []byte) bool {
	if bytes.HasPrefix(raw, []byte("<!--")) {
		return bytes.HasSuffix(raw, []byte("-->")) || bytes.HasSuffix(raw, []byte("--!>"))
	}
	return bytes.HasSuffix(raw, []byte(">"))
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
	if f.skip != "" {
		// The element was replaced at its start tag, so the edit could be
		// committed before its content and closing tag arrive.
		tag := f.skip
		f.skip = ""
		skipUntilClose(f.tz, tag)
		return false
	}
	tt := f.tz.Next()
	if tt != html.ErrorToken {
		f.openEnd = false
	}
	switch tt {
	case html.ErrorToken:
		// A tag cut off by the end of the input comes back as error raw.
		if raw := f.tz.Raw(); len(raw) > 0 {
			f.openEnd = true
			f.out.Write(raw)
		}
		return true
	case html.CommentToken:
		f.openEnd = !commentClosed(f.tz.Raw())
		f.out.Write(f.tz.Raw())
	case html.DoctypeToken:
		f.openEnd = !bytes.HasSuffix(f.tz.Raw(), []byte(">"))
		f.out.Write(f.tz.Raw())
	case html.StartTagToken, html.SelfClosingTagToken:
		// Raw before attributes: TagAttr rewrites Raw with lowercased
		// names, which breaks React hydration.
		f.raw = append(f.raw[:0], f.tz.Raw()...)
		name, hasAttr := f.tz.TagName()
		tag := knownTag(name)
		urlAttr := srcBlockableTags[tag]
		// Like browsers, the first of duplicate attributes wins. Values
		// point into the tokenizer and are only used before the next token.
		var class, id, src, httpEquiv []byte
		var haveClass, haveID, haveSrc, haveEquiv bool
		for hasAttr {
			key, val, more := f.tz.TagAttr()
			hasAttr = more
			switch {
			case string(key) == "class":
				if !haveClass {
					class, haveClass = val, true
				}
			case string(key) == "id":
				if !haveID {
					id, haveID = val, true
				}
			case tag == "meta" && string(key) == "http-equiv":
				if !haveEquiv {
					httpEquiv, haveEquiv = val, true
				}
			case urlAttr != "" && string(key) == urlAttr:
				if !haveSrc {
					src, haveSrc = val, true
				}
			}
		}

		if urlAttr != "" && tt == html.StartTagToken && len(src) > 0 {
			resolved := f.sc.resolveSrc(string(src))
			ctx := blocklist.MatchContext{PageDomain: f.sc.host, ResourceType: srcTagResourceType[tag]}
			if f.sc.proxy.shouldBlock(f.sc.clientIP, resolved, ctx) {
				// An empty comment takes the element's place, so the page
				// shows no gap or marker (SEC-05, SEC-09).
				slog.Debug("elemhide/stripped", "host", f.sc.host, "tag", tag, "url", resolved)
				f.out.WriteString("<!---->")
				f.stripped++
				f.edited = true
				if !voidElements[tag] {
					f.skip = tag
				}
				return false
			}
		}
		if f.observe(class, id) {
			f.edited = true
		}
		if tag == "body" && f.templateDepth == 0 {
			f.headPoint()
		}
		raw := f.raw
		isPolicy := tag == "meta" && bytes.EqualFold(bytes.TrimSpace(httpEquiv), []byte(cspHeader))
		if isPolicy && f.committed && (f.plan.kinds.script || f.plan.kinds.style) {
			// A <meta> policy governs only what is parsed after it, so code
			// injected earlier needed no nonce; what follows gets this one.
			if f.nonce == "" {
				f.nonce = newNonce()
			}
			raw = allowNonceInMetaPolicies(raw, f.nonce, f.plan.kinds)
		}
		if (tag == "svg" || tag == "math") && tt == html.StartTagToken {
			f.foreignDepth++
		}
		if isPolicy && !f.committed {
			f.metaSpans = append(f.metaSpans, span{f.out.Len(), f.out.Len() + len(raw)})
		}
		f.out.Write(raw)
		// The tokenizer reads <script/> as raw text too.
		if rawTextTags[tag] {
			f.rawText = tag
		}
		// <template/> opens a template too: HTML ignores the slash there.
		if tag == "template" && f.foreignDepth == 0 {
			f.templateDepth++
		}
	case html.EndTagToken:
		// Raw text ends only at its own end tag, the only one the
		// tokenizer returns inside it.
		f.rawText = ""
		f.raw = append(f.raw[:0], f.tz.Raw()...)
		name, _ := f.tz.TagName()
		tag := knownTag(name)
		if (tag == "head" || tag == "body" || tag == "html") && f.templateDepth == 0 {
			f.headPoint()
		}
		if tag == "body" || tag == "html" {
			f.emitTail()
		}
		f.out.Write(f.raw)
		if (tag == "svg" || tag == "math") && f.foreignDepth > 0 {
			f.foreignDepth--
		}
		if tag == "template" && f.foreignDepth == 0 && f.templateDepth > 0 {
			f.templateDepth--
		}
	default:
		f.out.Write(f.tz.Raw())
	}
	return false
}

// knownTag returns the tag names the filter acts on as constants, and ""
// for the rest, so no tag name is allocated.
func knownTag(name []byte) string {
	switch string(name) {
	case "script":
		return "script"
	case "iframe":
		return "iframe"
	case "noembed":
		return "noembed"
	case "noframes":
		return "noframes"
	case "noscript":
		return "noscript"
	case "plaintext":
		return "plaintext"
	case "style":
		return "style"
	case "textarea":
		return "textarea"
	case "title":
		return "title"
	case "xmp":
		return "xmp"
	case "object":
		return "object"
	case "embed":
		return "embed"
	case "meta":
		return "meta"
	case "head":
		return "head"
	case "body":
		return "body"
	case "html":
		return "html"
	case "svg":
		return "svg"
	case "math":
		return "math"
	case "template":
		return "template"
	}
	return ""
}
