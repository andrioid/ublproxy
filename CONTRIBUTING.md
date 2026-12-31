# Contributing to ublproxy

## Prerequisites

- [Mise](https://mise.jdx.dev) (recommended) — manages Go version and project tasks
- Go 1.27 or later (installed automatically by Mise, or manually)

Dependencies are minimal — see `go.mod`. `modernc.org/sqlite` was chosen because it is pure Go, so builds need no C compiler. `urfave/cli` gives every flag an environment variable. The compression, CBOR, DNS and QR code libraries cover what the standard library lacks.

Stay on one of Go's two latest major releases, since older ones get no security fixes. Bump the version in `mise.toml`, `go.mod`, `Dockerfile`, `ci.yml` and `release.yml` together.

## Getting started with Mise

Mise handles tool installation and provides project tasks. After [installing Mise](https://mise.jdx.dev/getting-started.html), run:

```sh
mise install    # installs Go 1.27
mise run build  # build the binary
mise run test   # run all tests
mise run dev    # build and start the proxy
mise run diagrams  # re-render web/public/arch-*.svg after editing a .mmd file (needs Node)
```

Pass flags through to the underlying command with `--`:

```sh
mise run dev -- --https-port 9090
mise run test -- -v -run TestPortal
```

The scripts in `scripts/` are also runnable directly without Mise.

## Building

```sh
mise run build
# or directly:
go build -o ublproxy .
```

This produces the `ublproxy` binary in the project root.

## Running

```sh
mise run dev
# or directly:
./ublproxy [flags]
```

See [CLI flags and environment variables](QUICK_START.md#cli-flags-and-environment-variables) for all options.

On first run, a CA certificate and key are generated in the `--ca-dir` directory. You need to trust the CA certificate (`ca.crt`) in your OS or browser for HTTPS interception to work without warnings. Restart your browser after trusting the certificate.

### Manual testing with curl

Start the proxy with a blocklist, then use curl to verify behaviour:

```sh
# Terminal 1: start the proxy
mise run dev -- --blocklist examples/dev.rules --blocklist examples/is.rules
```

```sh
# HTTPS (trusting the generated CA)
curl --proxy https://127.0.0.1:8443 --proxy-cacert ~/.ublproxy/ca.crt --cacert ~/.ublproxy/ca.crt https://example.com

# HTTPS (skip certificate verification — quick and dirty)
curl --proxy https://127.0.0.1:8443 --proxy-insecure -k https://example.com

# Mobile proxy (plain HTTP CONNECT — how iOS/Android connect)
curl --proxy http://127.0.0.1:8080 --cacert ~/.ublproxy/ca.crt https://example.com

# Fetch the mobile PAC file
curl http://127.0.0.1:8080/mobile.pac
```

### Verifying request blocking

Blocked hostnames return 403 for HTTPS (CONNECT) requests:

```sh
curl -v --proxy https://127.0.0.1:8443 --proxy-insecure -k https://ads.example.com 2>&1 | grep "< HTTP"
# Expected: HTTP/1.1 403 Forbidden
```

### Verifying element hiding

Element hiding uses CSS injection (`display: none !important`). Check for the injected style tag:

```sh
curl -s --proxy https://127.0.0.1:8443 --proxy-insecure -k https://1819.is \
  | grep 'display: none'
```

Responses carry no ublproxy header or marker, because pages can read both (SEC-09). A stripped element leaves an empty `<!---->` comment in its place, so the text on either side can't join into new markup. To see what filtering did, run with `--log-level debug`: each filtered page logs `elemhide/applied` with the number of hiding selectors injected and elements stripped, and each stripped element logs `elemhide/stripped` with its URL. Both counts can be 0, and hidden counts selectors, not visible elements.

### HTML encoding and fallback

INT-01 and INT-02 cover decompression and preserving the client's upstream
`Accept-Encoding` header, including its absence. PERF-03 covers recompression.
`html_encoding.go` keeps decoder-consumed wire bytes for replay ahead of the
unread upstream body on failure, and forwards unsupported or stacked encodings
unchanged. Responses with status 206 Partial Content or any Content-Range
header bypass HTML filtering and recompression before the body is read, keeping
range offsets, bytes and representation headers intact. This includes a 206
without Content-Range and a Content-Range header on another status.
A persistent upstream read error still prevents a complete transfer;
the proxy cannot recover bytes the upstream never delivered.

Modified HTML prefers the original gzip, Brotli or zstd coding whenever its
quality is positive. Otherwise it chooses the supported coding with the highest
quality (ties: gzip, Brotli, zstd), honoring an explicitly higher identity
quality; otherwise identity is the fallback if allowed. Explicit exclusions
override wildcards. An absent header preserves supported upstream compression (or identity if the
upstream is uncompressed); an explicitly empty header selects identity, per
[RFC 9110 section 12.5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3).
No acceptable output skips filtering and preserves the upstream response. Compression uses gzip
BestSpeed, Brotli level 1, and zstd SpeedFastest with one encoder worker to keep
CPU use reasonable on routers. This favors latency over the smallest output.

### Streaming HTML

`html_stream.go` filters HTML token by token as it arrives (#46). Before the
body is read, `planHTML` fixes what the rules can do to the page. Then one of
three paths applies:

1. **No edit possible** (no applicable hiding, scriptlet or URL rules): the
   response is forwarded untouched and streams as usual.
2. **Edit certain**: a scriptlet, site-specific CSS, a selector that can't be pre-checked
   (combinators, attributes, pseudo-classes, bare tags), a stripped embed, or
   a simple `.class`/`#id` selector whose classes or id have appeared. The
   edited header is committed: validators, digests and `Content-Length` are
   removed, `Vary` gains `Accept-Encoding`, and the body streams with an
   unknown length. Output is flushed whenever the filter would otherwise
   wait for the origin. A stripped embed commits at its start tag, without
   waiting for its content or closing tag.
3. **Undecided**: only later content can decide. The page is held. If it
   ends unedited, the exact original bytes and header are forwarded,
   validators and compression included (INT-02, INT-04). There is no hard
   size ceiling yet (deferred by the #46 memory decision): committing to an
   edited form past a size would break exact preservation, and there is no
   disk spooling.

**Temporary site recovery.** The planner resolves personal and network
selectors and their exceptions before applying a pause. When no selector
survives, the pause alone leaves caching and conditional reloads unchanged.
Otherwise recovery suppresses the CSS, keeps the normal document revalidation
refetch and prevents storage of the revealed HTML. Existing `no-store` policies
are preserved unless `must-understand` could override them (RFC 9111 §5.2.2.3). This avoids reusing a revealed page after undo or expiry.
The decision happens before reading the body, so generic rules can still
trigger the safeguard even if nothing ultimately matches. Scriptlets and
resource blocking stay active. Run `go test . -run '^TestRecovery'` for
scope, cache directives and conditional reloads.

The head includes site-specific selectors even if their classes or IDs first
appear after load. The filter records the head insertion point at the first
`</head>`, `<body>`, `</body>`, `</html>` or the end of the page. Committing
the HTTP headers can happen earlier. Until the buffer containing that point
drains to the encoder, simple generic selectors that match go into the head
too. This lets the browser hide matching elements before painting them.
The filter still drains at the existing size threshold and flushes before
reading more from the origin. It never waits for more matches. See the
[browser fixtures and CSS budget experiment](BROWSER_FIXTURES.md#generic-css-experiment).

Selectors first matched after that buffer drains share one `<style>` at
the end of the body (#61), just before the
first `</body>` or `</html>` outside `<template>`, SVG and MathML, or at the
end of the page. On two captured React pages, a `<style>` inside the
server-rendered tree caused hydration errors and the same CSS at the end of
the body did not. That is evidence for those pages, not a guarantee for other
frameworks or versions; the `hydration` [browser fixture](BROWSER_FIXTURES.md)
only simulates that behaviour. Tradeoffs and limits:

- An element matched late renders until the end of the body arrives: on a
  slow or long-streaming page a late generic ad can show, and shift the
  layout, for that long. Site-specific CSS is in the head from the start and
  is unaffected.
- The style goes inside any element the page leaves open before `</body>`,
  such as a `<p>` whose optional closing tag is omitted.
- It becomes the body's last child, so site CSS or script relying on
  `body > :last-child` or `document.body.lastElementChild` sees it.
- A page that ends inside markup (an unclosed `<textarea>`, `<script>`,
  `<style>` or other raw-text element, comment, doctype, tag, `<template>`,
  SVG or MathML) gets no CSS or head content at its end: appended markup
  would not become an element there, and ublproxy does not add markup to
  close what the page left open. Only pending injections are skipped. CSS
  and scriptlets already placed in the head remain intact, and skipped
  selectors do not count as hidden.

A match inside a template still counts, because script may clone it into the
page. Head content is never placed inside a template. CSP nonces follow
the kinds ublproxy may still inject once the header is committed (see
[ADBLOCK_SYNTAX.md](ADBLOCK_SYNTAX.md#sites-with-a-content-security-policy)).
Meta policies are rewritten as they stream; one that arrives after commit
gets a nonce then, because a `<meta>` policy only governs what follows it.

Memory: a held page costs its wire bytes (kept for exact replay) plus its
filtered output, so about twice the decoded page for identity responses.
Residual memory therefore grows with the size of undecided pages and with
how many are in flight. Both holds use `chunkBuffer` (`chunk_buffer.go`),
which grows without copying, and edits to held output (head content, meta
nonces) are applied as it is written out rather than in place. A committed
stream hands output to the encoder once `drainSize` has built up, and the
encoder is flushed to the client before every upstream read that follows,
even when nothing new was written since. Per-tag work
allocates nothing that grows with the page. Only class and id values that
some selector names are tracked, as token numbers, so long or numerous
unrelated values cost nothing. Encoders of completed responses are reused.

Selector data: each rule set's generic selectors (no domain constraint, the
bulk of a list) are indexed by the tokens they need once, when the rule set
is published (`ruleSelectors` in `selector_index.go`, kept in
`RuleSet.Derived`): the baseline before its snapshot is stored, a personal
rule set when it is loaded. The index is built from rules alone and never
changes, and it is dropped with its rule set, so a reload, an edited
personal list or a new exception takes effect from the next response. A
response's plan shares the index and applies that site's exceptions as a
mask: the baseline's own `#@#` rules and the client's personal ones for
baseline selectors, the personal rule set's own for personal selectors.
A site's own selectors and exceptions come from site lookups the rule set
builds at the same time (`RuleSet.ElementHidingForSite`): domain-scoped
rules and exceptions keyed by each domain they include, or by label
sequence for `entity.*` patterns, with exclude-only rules checked on every
lookup. A response looks up its host and each parent domain, takes the
candidate rules in rule order and confirms each with the rule's own domain
test, so `~` exclusions, subdomains, entities and exception precedence are
unchanged. Rules with a matching positive domain go into the head even before a token match.
Simple exclusion-only rules still use a response-local token index. They
remain subject to `$specifichide` because the list gives them a domain constraint. Nothing about a
looked-up site is kept: rule sets used to cache each visited site's
selectors and CSS, which grew with every site browsed.
`ElementHidingForDomain` still builds a site's full stylesheet, for
callers outside the response path, and keeps none of it. Order and
duplicates are those of `mergeElementHidingSelectors`, which tests compare
against. Each distinct exception is found through its token's selectors,
unless those lists together outgrow the rule set's selectors (exceptions on
selectors that share a class), when one pass over the selectors checks
each against the exceptions instead, so masking costs at most one pass.
Cost: loading a rule set takes longer and each one, personal ones included,
retains its index and site lookups: for the browser benchmark's
`filter-simple` list (10,001 cosmetic selectors, none site-scoped), about
5 ms and 763 KiB; site-scoped rules and exceptions add a little more. Per response, filtering no
longer grows with the list's size, apart from one counter per selector for
the page being filtered.

Errors before commit forward the original response, so corrupt bytes pass
through as received and an upstream failure is reproduced. After commit, an
upstream, decoding or client failure aborts the response
(`http.ErrAbortHandler`) instead of ending a truncated page cleanly.
Client cancellation cancels the upstream request.

`applyElementHiding` is the buffered form of the same filter. Unit tests use
it, and it also sets `Content-Length`, because its whole body is known. The
`stripBlockedResources` and `filterSelectors` test helpers drive the
production token filter.

### HTTP semantics

INT-04: requests and responses that need no filtering keep their HTTP
semantics. `prepareOutboundHeaders` and `writeResponseHeader` in `http.go`
handle both directions, and every forwarding path uses them (explicit HTTP,
CONNECT, transparent HTTPS and, through `handleHTTP`, plaintext transparent
HTTP):

- Hop-by-hop fields, including those a `Connection` header names, are
  removed both ways (RFC 9110 section 7.6.1). `TE: trailers` is kept for gRPC
  and similar clients. To an HTTP/1.1 origin it is nominated in `Connection`
  (RFC 9110 section 10.1.4). An HTTP/2 origin gets no `Connection` header (RFC
  9113 section 8.2.2), so the nomination is added once net/http has chosen
  the connection (`withUpstreamTrace`).
- A missing `User-Agent` stays missing, and so does a missing `Content-Type`:
  net/http would otherwise add its own product name or a sniffed type.
- Request and response trailers are forwarded. HTTP/2 can send trailers
  after a body of known length, HTTP/1.1 only after a chunked one, so a
  message that declares trailers (a `Trailer` header) is forwarded without
  its length; messages without declared trailers keep theirs, with no extra
  buffering. Limit: trailers an HTTP/2 origin sends without declaring them
  are lost when a known-length response goes to an HTTP/1.1 client. An edited page drops the trailers that describe the
  original bytes (`representationFields`: digests and validators), as its
  header does. 1xx responses such as `103
  Early Hints` are forwarded with this hop's `Via` entry, except 100 and
  101, which net/http and the upgrade path handle.
- `Via` gains one entry after any existing chain: the protocol version
  received, then the generic pseudonym `proxy` (RFC 9110 section 7.6.3). It
  names no product, account, portal or machine (SEC-09). An added `Date` is
  required by RFC 9110 section 6.6.1.
- Conditional requests are forwarded as sent (RFC 9110 section 13.2.1). A
  browser may hold a validator for a page it cached before a rule applied,
  so a 304 for a bodiless document `GET` (`Sec-Fetch-Dest` document, iframe
  or frame, or `text/html` in `Accept` without `Sec-Fetch-Dest`) is followed
  by one unconditional fetch when some rule could edit the page or a
  `$csp`/`$permissions` rule matches it, even without HTML rules. The proxy
  cannot tell whether the browser's copy was filtered, so whatever that
  refetch returns goes to the client through normal handling (filtering and
  header modifiers included), even when the body and validators are
  unchanged, weak, missing or different. Errors such as 503 are forwarded
  as they are, with no further retry. Only a refetch that fails before any
  response arrives leaves the origin's 304 in place, with a warning
  (`http/refetch`) that names no URL, client or error text; that cached copy
  may predate a rule change. A refetch whose body fails is aborted like any
  other response, never replaced by the 304. There is never a second
  refetch. Ranges, `If-Range`, `If-Match`, `If-Unmodified-Since`, unsafe or
  body-bearing requests and sub-resources are never refetched.
  Cost: with lists loaded, every document revalidation costs a full
  download instead of a 304. Limit: a page the browser still considers
  fresh is reused without contacting the proxy, so a new rule reaches it
  only when it expires or is reloaded.
- Policy-safe revalidation: a 304 updates the header the browser stored
  (RFC 9111 section 4.3.4), so `$csp`/`$permissions` values are never added
  to one, including the refetch-failure fallback and 304s that cannot be
  refetched; they would replace the site's own policies. A full response
  that gets added policies loses `ETag` and `Last-Modified`, so the browser
  cannot revalidate that modified copy back into use after the rule changes
  or is removed (`modifierPolicies.applyTo`). That includes validators sent
  as trailers: they leave the `Trailer` declaration before the header is
  forwarded and are dropped again after the body (`dropValidators`), also
  when the origin did not declare them. Copies cached by earlier
  versions, which did add policies to 304s, stay stale until the browser
  fetches the page in full.
- Responses that cannot have content (1xx, 204, 205, 304 and responses to
  `HEAD`, RFC 9110) are never treated as HTML pages, whatever their
  `Content-Type` (`bodyless`): editing one would give it a body, a nonce in
  its policy and new metadata, and a 304's header replaces the browser's
  stored one.
- Revalidation memo (offline experiment, closed): a short-lived keyed digest
  of unchanged results, which would answer a repeated revalidation with a 304
  instead of the one-time refetch, was benchmarked on synthetic loopback
  fixtures only (warm median 1.022 ms to 0.072 ms, 2 origin `GET`s to 1,
  65,559 body bytes saved each way). It was rejected and is not
  implemented: with the same strong `ETag` and identical HTML, a hit missed a
  `Content-Security-Policy` the origin had just added and sends only on a full
  200, and shared hits can reveal other users' recent activity through
  timing. The figures say nothing about real lists, rule publication or
  network latency. The single refetch stays.

### Intercepted HTTP protocols

INT-03 covers HTTP/2 on both hops of intercepted HTTPS, in CONNECT and
transparent mode. Client ALPN and upstream negotiation are independent;
HTTP/1.1 remains available on either side. The outer explicit proxy connection
and transparent portal serving are unchanged.

After the existing TLS handshake and trust tracking, `proxyTLSRequests` runs
`net/http.Server` over a single-connection listener. Its handler binds the
request URL to the intercepted destination and uses `handleHTTP` for filtering.
Filtering URLs omit the default HTTPS port (`https://example.com/ad.js`) and
retain nondefault CONNECT ports (`https://example.com:8443/ad.js`). Both the URL
and upstream Host remain pinned to the intercepted destination, regardless of
an absolute-form request authority or HTTP/2 `:authority`. The incoming body's
ContentLength is preserved when constructing outbound requests, including -1
for unknown-length uploads. A known-empty body (length zero) becomes
`http.NoBody`, since an HTTP/2 server can wrap even an empty body and a Go
client request with a nonnil body and length zero otherwise means unknown
length. This preserves explicit zero-length POSTs without buffering or
reclassifying genuinely unknown uploads, even those that end empty.

The listener preserves `ConnectionState` on its wrapped TLS connection so Go's
server recognizes negotiated HTTP/2. It waits for the connection to close;
connection teardown waits for registered handlers. The connection context
cancels upstream requests during transparent shutdown, and normal disconnects
or HTTP/2 stream resets cancel the associated request context.

Let `net/http` frame downstream responses. An upstream HTTP/2 response can
have neither Content-Length nor Transfer-Encoding; writing that response with
`http.Response.Write` to an HTTP/1.1 client can leave the client waiting forever.
The shared server supplies the appropriate framing and supports keep-alive.
If an upstream body read or downstream write fails after headers have been
sent, forwarding panics with `http.ErrAbortHandler`. This lets the server close
the HTTP/1.1 response or reset the HTTP/2 stream instead of marking a truncated
body complete. Server-sent events (including media type parameters) and other
unknown-length responses flush headers and each copied write, following Go's
ReverseProxy policy. Ordinary known-length downloads retain normal buffering.
This reproduces one possible explanation for the historical Cloudflare hangs,
not confirmation of their original cause. Enabling HTTP/2 is not a fix for
Hacker News returning HTTP 419.

RFC 6455 WebSocket requests retain their Upgrade headers and use Go's
HTTP/1.1 upgrade transport path, including when an HTTP/2 connection is already
pooled for that origin. Hijacking must replay buffered client bytes before
reading the socket. Extended CONNECT WebSockets over HTTP/2 are not implemented.

`http2_test.go` exercises real CONNECT and transparent listeners, with generated
client trust roots and a verified local TLS upstream. Run the protocol matrix,
multiplexing, filtering, unknown-length framing, cancellation, lifecycle,
WebSocket upgrade and certificate rejection regressions with:

```sh
go test . -run TestInterceptedHTTP2 -count=1 -timeout=90s
```

The framing regression uses a connection deadline and follows each response
with another request on the same connection. It covers unmodified HTML,
filtered HTML and non-HTML responses. These local tests do not establish
compatibility with every browser, CDN or real transparent firewall deployment.
`http2_review_test.go` adds the review regressions for canonical anchored URL
rules, nondefault ports and hostile request authorities, aborted bodies after
a delivered prefix, live SSE events, and known/unknown upload lengths. Each
runs through both public proxy modes and every hop-protocol combination. An
additional check ensures ordinary known-length downloads do not explicitly
flush on every write.
HTTP/3 behavior is unchanged.

### Comparing proxy vs direct

```sh
# Through the proxy
curl -s --proxy https://127.0.0.1:8443 --proxy-insecure -k https://some-site.com > tmp/with-proxy.html

# Direct
curl -s https://some-site.com --compressed > tmp/without-proxy.html

diff tmp/without-proxy.html tmp/with-proxy.html
```

For repeatable comparisons, use `transparency_test.go` rather than public
sites. Each test fetches one local, generated-certificate origin directly and
through interception, using the same downstream protocol for both, across
CONNECT and transparent TLS with every HTTP/1.1–HTTP/2 hop combination from
#43. They compare:

- unmodified HTML with lists loaded: exact bytes, compression, validators,
  `Vary` and both CSP headers
- time to first byte for slowly arriving unmodified HTML
- request headers the origin receives: no invented `User-Agent`,
  `Forwarded` or `X-Forwarded-*`, one generic `Via` entry, `TE: trailers`
  kept and nominated only on HTTP/1.1, `Connection`-nominated fields removed
- request trailers, response trailers (and none stale after an edit, nor
  validator trailers after an added policy), a
  `Content-Type` the origin omitted (an added `Date` is required by RFC 9110),
  `Connection`-nominated response fields and `103 Early Hints` with `Via`
- revalidation of a page that was cached unfiltered after a rule starts to
  apply, the refetch guards and outcomes, and refetch failures
- bodyless responses labelled `text/html` (an ineligible 304, the 304 after
  a failed refetch, 204, 205 and `HEAD`) under a rule whose edit is certain

Header order and capitalisation, TLS handshakes and HTTP/2 settings are known
to differ and are not compared: ublproxy does not imitate client fingerprints.
`html_stream_test.go` covers the three streaming paths, edits after commit,
a large unchanged page, errors and cancellation, across the same matrix. It
also covers CSP nonces (late `<meta>` policies, the reserved style nonce),
`<template>` content, commit at a stripped element's start tag, compound
selector presence, and allocation regressions for per-tag work and held
buffers.

`scripts/html-csp-browser.mjs` checks in Chromium what actually applies:
injected scriptlets and CSS under header and late `<meta>` policies, CSS
around `<template>`, and that the site's own inline code stays blocked.
Fixtures come from `TestHTMLBrowserFixtures` (the production filter), and
every request is intercepted, so it runs offline. It needs Playwright and a
Chromium build:

```bash
PLAYWRIGHT_MODULE=/path/to/playwright/index.mjs \
CHROMIUM_EXECUTABLE=/path/to/chrome-headless-shell \
node scripts/html-csp-browser.mjs
```

Results are written to `tmp/html-csp-browser/`.

### Filter list benchmarks

For parser coverage, see the [filter compatibility tests](FILTER_COMPATIBILITY.md). For exact URL changes and full-list timings, see [query cleanup](FILTER_COMPATIBILITY.md#query-cleanup).
For desktop and touch checks of hiding, focus, controls and scrolling, see
the [browser fixtures](BROWSER_FIXTURES.md).

Run the same offline workload with different local list snapshots or revisions.
Without `BENCH_FILTER_LISTS` the benchmark generates 5,000 host, 5,000 path
and 5,000 cosmetic rules, plus a rule to remove `utm_source`. The synthetic
query checks that `v` survives while `utm_source` is removed. With local lists,
the supplied rules determine whether the query changes. Separate paths with
the platform path separator (`:` on Unix, `;` on Windows). Record the input
hashes alongside your results so another run can use the same bytes.

```bash
go test . -run '^$' -bench '^BenchmarkFilterLists$' -benchmem -count=5
BENCH_FILTER_LISTS=tmp/easylist.txt:tmp/easyprivacy.txt \
  go test . -run '^$' -bench '^BenchmarkFilterLists$' -benchmem -count=5
```

Each run adds a host block and a late cosmetic match for the browser benchmark
article. Loading includes parsing in memory and preparing element hiding.
`retained-B` estimates the live heap change after GC for one prepared ruleset.
It can vary with other runtime allocations. `B/op` includes temporary allocations.
Matching covers parameter removal and blocking for a host and a query URL.
HTML timings use the buffered filter with a warm selector index. The two
article variants differ by a late element. Additional lists can match either.
`injected-B` is the net change in uncompressed page bytes. Timings exclude
disk reads, source tracking, HTTP transport and rendering.

### Browser benchmark

`scripts/html-browser-bench.mjs` compares page loads in Chromium directly and
through a real intercepting ublproxy, with empty lists and two filtering
profiles. `TestBrowserBenchServer` (`browser_bench_test.go`) serves a local
origin, one proxy per profile and a control endpoint for origin request
counts; nothing leaves loopback. Both paths present the same leaf
certificates, trusted by SPKI, so Chromium caches as it would normally.

- Pages show the same heading, hero image and article. Variants: fast and
  staged (three parts, 150 ms apart) with no match, an early edit (a blocked
  script) or a late match, a cacheable page and two `no-cache` pages with an
  `ETag`, one that filtering edits and one it leaves unchanged (so the
  browser keeps the origin's validator and the 304 refetch runs). Every page
  embeds a blocked image.
- Profiles: `filter-simple` has 20,001 URL rules (20,000 generated tracker
  hosts and the page's ad host) and 10,001 simple cosmetic selectors (5,000
  class, 5,000 id and the page's late ad class), which select the no-match,
  early and late paths; `filter-list` adds 300 complex generic selectors, as
  real lists have, which make every page's edit certain at its start.
  Filler rules are synthetic and never match.
- Each trial loads cold in a fresh context, then warm in the same context.
  The script fails if a cold load touches the cache, a warm load misses it
  for cacheable resources, the visible content differs, or the origin's
  request and refetch counts are not what the cache state implies.
- It reports TTFB, FCP, LCP, load, bytes on the wire (CDP), browser requests,
  cache hits and origin requests: median and IQR over the trials. Waits are
  on browser events; timings are reported, never asserted.
- Limits: loopback has no network latency or loss, pages are small and
  synthetic, and rules are synthetic, so absolute numbers say little; the
  comparison between modes is the point.

```bash
PLAYWRIGHT_MODULE=/path/to/playwright/index.mjs \
CHROMIUM_EXECUTABLE=/path/to/chrome-headless-shell \
BENCH_TRIALS=7 BENCH_LABEL=branch node scripts/html-browser-bench.mjs
```

Results go to `tmp/html-browser-bench/<label>/` (`summary.md`,
`samples.json`). To compare another build, run the same script there with
`browser_bench_test.go` copied in (it uses only APIs main also has) and
`BENCH_EXPECT_REFETCH=0` if that build has no 304 refetch.
`TestBrowserBenchFixture` checks the fixture itself without a browser.

### Writing timing-sensitive tests

Tests are event-driven: a passing test never waits for a timer.

- **Gate the origin on what the client has observed.** A streaming fixture
  (`streamOrigin.holdTail`) sends its first part, then blocks on a channel
  that the test closes only after the client has received that part. That
  proves the part streamed. Defer the release so a failed assertion cannot
  leave a handler blocked during cleanup.
- **Prove that something did *not* happen with `testing/synctest`**, not a
  pause. `TestHTMLStreamNoCommitBeforeDecision` runs the filter over an
  in-memory pipe in a synctest bubble. `synctest.Wait` returns once the
  filter is blocked reading the next chunk, so "nothing was sent before the
  decision" holds regardless of machine speed.
- **Timeouts only bound failure.** Connection deadlines and `select` guards
  (`streamGuard`) are there so a broken build fails instead of hanging.
  Successful runs never reach them, so do not tune them to make a test pass.
  When a test expects an error, check that it is not the test's own deadline
  (`errBodyTimeout`, `isDeadlineError`): a hang must not pass as the expected
  failure.
- **No sleeps on the success path.** If a test needs to know that a
  goroutine reached a point, have it signal a channel.
- Slow matrix subtests call `t.Parallel()`. Keep per-test state on the
  fixture (its own proxy handler and origin), not in package variables.

`TestSelectiveInterceptionEligibility` measures, offline, whether deciding
before decryption could avoid interception. It covers empty, host-only,
modifier-only, cosmetic-only (one site and generic), mixed, personal and
personal-only rules (signed in and guest), including a third-party script on a
page whose host has no named rule. Each fixture gets a pre-decryption category
and an observed outcome after inspection. Pre-decryption categories are
blocked, explicit passthrough, safe (no loaded rule can act on the host),
heuristic candidate (only blocks for other hosts, so the host's pages may
still embed something inspection would strip) and needs inspection. Observed
outcomes are blocked, unchanged on the wire, same content in a changed
representation, and content or headers modified. Blocks and passthrough use
the production decisions. The rest is judged one rule line at a time, because
`$removeparam`, `$csp`, `$permissions`, `$header` and `$redirect-rule` rules
are not in `RuleCount()`, and lines added directly have no source catalogue
entries. `TestPreDecryptionClassificationIsolatedSets` checks each rule kind
on its own, and fixture rules must parse. Run with `-v` to print the counts.
The test asserts the content-level outcomes and that they agree across the
protocol matrix. It records nothing at runtime and keeps no browsing history.
Its limits: synthetic fixtures only, rule sets fixed for each connection (no
rule changes during long-lived connections), and conservative judgement. Any
network line other than a plain host block, including exceptions, counts as
able to act on every host.

### Combining blocklists

```sh
mise run dev -- --blocklist examples/is.rules --blocklist examples/dk.rules
```

### Using remote blocklists

The `--blocklist` flag accepts URLs. Lists are downloaded at startup (5-second timeout) and cached in the database for 24 hours. If a later download fails, the last good cached copy is used. "Refresh all" in the portal downloads only the requesting user's enabled subscriptions and preserves failed downloads and unrelated cache entries.

```sh
mise run dev -- --blocklist https://easylist.to/easylist/easylist.txt --blocklist examples/dk.rules
```

## Testing

Shared-filtering design and API contracts live in
[NETWORK_FILTERING.md](NETWORK_FILTERING.md). Network regressions cover SQLite
audit atomicity, public-only fetching, source identity and snapshot publication.
Keep test/build artifacts under `tmp/`; set `TMPDIR` and `GOCACHE` there when the
default locations are unavailable.

```sh
mise run test
# or directly:
go test ./...
```

### Browser testing

For visual verification of proxy behavior in a real browser, use `playwright-cli` (installed via mise):

```sh
# Terminal 1: start the proxy
mise run dev -- --blocklist examples/is.rules

# Terminal 2: open a browser through the proxy
mise run browser -- https://example.is

# Terminal 2: open a browser without the proxy (for comparison)
mise run browser-no-proxy -- https://example.is
```

The proxy session uses `playwright-cli-proxy.json` which configures the proxy address and ignores HTTPS certificate errors from the MITM CA.

Interact with sessions using `playwright-cli -s=proxy <command>` or `playwright-cli -s=no-proxy <command>`:

```sh
# Take comparison screenshots
playwright-cli -s=proxy screenshot --filename=tmp/with-proxy.png
playwright-cli -s=no-proxy screenshot --filename=tmp/without-proxy.png

# Check for element hiding CSS in the page
playwright-cli -s=proxy eval "[...document.querySelectorAll('style')].map(s => s.textContent).filter(t => t.includes('display: none'))"

# Close sessions when done
playwright-cli close-all
```

For verbose output:

```sh
mise run test -- -v
# or directly:
go test -v ./...
```

Tests are fully self-contained — they spin up in-memory CA certificates, local upstream HTTP/HTTPS servers, and a proxy instance per test. No network access or external services required. Setup-memory tests create the gitignored `tmp/` directory themselves on a clean checkout, then remove their temporary database directories during test cleanup. They also hold a real SQLite write lock to check that handshake tracking and expiry reads remain responsive, and verify background persistence, coalescing, retries, shutdown flushing and the rendered setup wizard.

## Website development

The public website is a static Astro project in `web/`, separate from the Go portal. Use Node 24 and run:

```sh
npm ci --prefix web
npm test --prefix web          # builds and checks the deployable artifact
npm run dev --prefix web      # http://localhost:4321/ublproxy/
npm run preview --prefix web  # previews the last production build
```

See [web/README.md](web/README.md) for asset locations, local font provenance and the Pages workflow. The dependency lockfile is committed; build output is ignored. Pages builds and tests PRs and deploys only from `main` or a manual dispatch.

The subscription cache regression tests in `subscription_cache_test.go` and `subscription_refresh_test.go` use channels to pause downloads while subscriptions change or refreshes overlap. Per-user cache versions guard rule publication; invalidation finishes before mutation responses, and rule loading runs without holding the publication lock. Each persisted URL cache entry also has a revision: lazy downloads replace an entry only if its revision still matches the snapshot from before the download, so an older response cannot overwrite a completed refresh, even if its content and timestamp are identical. Existing databases gain this column automatically.

Explicit refreshes reserve a generation per URL before downloading; only the latest-started generation can publish, even if the newer refresh fails. An active explicit refresh prevents lazy cache writes for that URL. URL locks protect only reservation and cache operations, never downloads or validation; unrelated URLs use independent locks. Refreshes update the shared URL cache but invalidate only the requesting user's in-memory rules; other users and baseline rules keep their loaded snapshots until their normal reload.

Every download is scanned completely using the same line-length limits as `RuleSet.LoadReader` before cache replacement. Cached copies are also validated before application, so a failed scan cannot leak prefix rules into a combined RuleSet. Unsupported filter syntax remains tolerated as before. A failed download or validation uses the previous copy only if it can be read completely.

`POST /api/subscriptions/refresh` returns counts (`refreshed`, `failed`, `superseded`) and a `results` array containing each URL's `status` (`refreshed`, `failed` or `superseded`), `cachedFallback` boolean and optional `error`. `cachedFallback` is true only for a failed list with a usable persisted copy. HTTP 200 uses aggregate `status: "ok"` for complete success (including an empty enabled list), `"partial"` for mixed outcomes, or `"superseded"` when all results were replaced by newer refreshes. When every attempted list fails, HTTP 502 returns `status: "failed"` with the same per-list details, even if some lists can fall back to cache. HTTP 500 is reserved for failure to list subscriptions. The portal displays these details, including on HTTP 502, rather than claiming all lists refreshed.

Run the portal handler regression tests with `node --test static/*.test.mjs` (Node 24). They exercise the actual inline handler with stubbed fetch and DOM boundaries, and run in the CI `portal` job.

The portal review script uses local API fixtures and the actual embedded HTML,
CSS and JavaScript. See [PORTAL.md](PORTAL.md) for the viewport/role/state matrix,
accessibility checks, Go-rendered setup fixtures, settled-transition captures and review limitations. It writes all screenshots and
accessibility evidence under `tmp/portal-review/`.

## Website images

- `web/public/og-image.png` is a 1200x630 screenshot of `web/public/og-image.html`. Edit the HTML and take a new one with `playwright-cli`.
- `web/public/portal-*.png` are screenshots of the portal with mocked API responses, so they contain no real browsing data.

## Project structure

Proxy code lives in `package main` in the project root. The `internal/` directory contains packages that are internal to the application. The API handlers (`api*.go`) stay in `package main` on purpose: they share sessions, the activity log and rule reloads with the proxy, so a separate package would only add plumbing.

```mermaid
graph TB
    subgraph Main["package main (project root)"]
        direction TB
        MAIN["main.go<br/><i>CLI, wiring, startup</i>"]
        PROXY["proxy.go<br/><i>Rule loading, request dispatch</i>"]
        CONN["connect.go<br/><i>CONNECT, TLS MITM</i>"]
        HTTP["http.go<br/><i>HTTP forwarding</i>"]
        TRANS["transparent.go<br/><i>Transparent proxy, SNI, captive portal</i>"]
        PORTAL["portal.go / portal_https.go<br/><i>Portal UI, setup wizard</i>"]
        API["api*.go<br/><i>REST API, WebAuthn, rules, subscriptions</i>"]
        INJECT["elemhide_inject.go<br/><i>CSS + scriptlet injection</i>"]
    end

    subgraph Internal["internal/"]
        BL["blocklist/<br/><i>Adblock parsing, matching,<br/>element hiding, resource types</i>"]
        CA["ca/<br/><i>CA generation, cert cache</i>"]
        ST["store/<br/><i>SQLite persistence</i>"]
        WA["webauthn/<br/><i>Minimal WebAuthn server</i>"]
        MC["mobileconfig/<br/><i>Apple .mobileconfig profiles</i>"]
    end

    subgraph Static["static/ (go:embed)"]
        UI["portal.gohtml, rules.gohtml,<br/>subscriptions.gohtml, activity.gohtml,<br/>users.gohtml, setup.gohtml, nav.gohtml"]
        JS["shared.js"]
        CSS["shared.css"]
    end

    MAIN --> PROXY
    PROXY --> CONN
    PROXY --> HTTP
    PROXY --> TRANS
    PROXY --> INJECT
    MAIN --> PORTAL
    MAIN --> API

    PROXY --> BL
    PROXY --> ST
    CONN --> CA
    TRANS --> CA
    API --> WA
    API --> ST
    PORTAL --> MC
```

| File | Responsibility |
|---|---|
| `main.go` | CLI flag parsing, wiring, startup (explicit vs transparent mode) |
| `proxy.go` | Proxy handler, baseline/per-user rule loading, request dispatch |
| `http.go` | Plain HTTP request forwarding, hop-by-hop header stripping |
| `connect.go` | CONNECT method handling, TLS MITM, passthrough tunneling |
| `transparent.go` | Transparent proxy: SNI extraction, captive portal, trust tracking |
| `portal.go` | Portal, setup page, mobile PAC, and QR code serving (embeds static HTML) |
| `portal_https.go` | HTTPS listener, TLS termination, request routing |
| `api.go` | API handler, routing, CORS, and auth middleware |
| `api_auth.go` | WebAuthn registration and login API endpoints |
| `api_rules.go` | Per-user blocking rule CRUD API |
| `api_subscriptions.go` | Per-user blocklist subscription API |
| `api_activity.go` | Activity log API (recent events and stats) |
| `api_users.go` | Admin user management API |
| `activity.go` | In-memory activity log ring buffer |
| `elemhide_inject.go` | Element hiding selector merging, CSS and scriptlet tags, and the buffered `applyElementHiding` |
| `html_stream.go` | Streaming HTML filter: plans edits, holds undecided pages, strips embeds, injects CSS and scriptlets, re-encodes |
| `chunk_buffer.go` | Buffer that grows without copying, for held pages and their replay |
| `selector_index.go` | Per-rule-set index of generic hiding selectors, and per-response exception masks (site lookups are in `internal/blocklist/elemhide.go`) |
| `html_encoding.go` | Output encoding negotiation, wire-byte recording and representation headers |
| `csp.go` | Adds a per-response nonce to content security policies so injected CSS and scriptlets run |
| `websocket.go` | WebSocket upgrade detection and tunnel support |
| `session_map.go` | Client IP to session/credential mapping |
| `log.go` | Request and error logging to stderr |
| `internal/blocklist/` | Blocklist parsing (adblock + hosts-file), hostname matching, element hiding, resource type detection |
| `internal/ca/` | CA certificate generation, loading, per-host cert cache |
| `internal/store/` | SQLite persistence for credentials, sessions, rules, subscriptions, and cache |
| `internal/webauthn/` | Minimal WebAuthn server (ES256/P-256 with "none" attestation) |
| `internal/mobileconfig/` | Apple .mobileconfig profile generation |
| `static/` | Embedded HTML, CSS, JS for portal UI and setup wizard |

## Brand design

Read [the brand design contract](PORTAL.md#brand-design) before changing portal
or setup visuals. It links the shared identity to the portal's typography,
contrast, accent roles and control treatment.

## Code style

- Functional style over object-oriented
- Early returns, no `if/else` chains
- Descriptive names using domain wording
- Comments explain *why*, not *what*
- Minimal dependencies — warranted additions only
