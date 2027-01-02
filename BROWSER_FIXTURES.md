# Browser fixtures

The [browser CI job](.github/workflows/ci.yml) checks page usability, CSP, templates and cross-site journeys on pull requests to `main`. All checks use local pages in Chromium and require no live websites.

## Running

From the repository root with Go 1.27, Node 24, `playwright-core` and a Chromium headless shell:

```sh
export PLAYWRIGHT_MODULE=/path/to/playwright-core/index.mjs
export CHROMIUM_EXECUTABLE=/path/to/chrome-headless-shell
node scripts/browser-fixtures.mjs
node scripts/html-csp-browser.mjs
BROWSER_JOURNEYS=1 go test . -run '^TestBrowser(SignIn|Checkout|Downloads|Media)$' -count=1
```

The browser scripts default to the `playwright` package, its bundled browser and `go`. Use `GO_BINARY` to select another Go executable. The CSP runner writes results to `tmp/html-csp-browser/`. The usability runner writes these files to `tmp/browser-fixtures/`.

- `fixtures.json`: the filtered pages.
- `results.json`: per-run observations, diagnostics and failures.
- `summary.md`: the table of known limitations.

The script exits with 1 if any assertion fails.

`TestBrowserCompatFixtures` runs with `go test ./...`. Without a browser, it checks each fixture's premises:

- The filtered page contains the CSS needed for each expected hide.
- Controls, tab stops and the site's script survived filtering.
- Delayed markup does not appear in the HTML.

## Cross-site journeys

Each journey runs in fresh desktop Chromium directly, through a CONNECT proxy with empty rules and through the same kind of proxy with one filter. The runner exempts the fixture public keys from Chromium certificate checks. It leaves the system trust store unchanged.

- `TestBrowserSignIn` checks a simulated identity provider, an authenticated reload and tracker blocking.
- `TestBrowserCheckout` checks the form submission to a simulated payment provider, query cleanup on return and a receipt reload without a second payment.
- `TestBrowserDownloads` compares redirected downloads with and without a signature-shaped query. It checks the exact query at the origin and the downloaded filename and contents. No signing service is involved.
- `TestBrowserMedia` plays a silent clip in a cross-site frame, checks tracker blocking and probes byte ranges and title revalidation in that frame.

The 0.6-second WebM test pattern is checked in so CI needs no media tools. To regenerate it locally, run

```sh
ffmpeg -f lavfi -i testsrc2=size=64x48:rate=10 -t 0.6 -an -c:v libvpx -threads 1 -fflags +bitexact -flags:v +bitexact testdata/clip.webm
```

## How the usability checks work

`compatFixtures` in `browser_fixtures_test.go` builds each production case and filters it with `applyElementHiding` for `example.com`, through `filterPage`. The separately labeled prototype uses the same HTML filter with an experimental plan. `TestBrowserCompatFixtureFile` writes those pages to JSON when `BROWSER_COMPAT_FIXTURES` is set. Chromium serves each page from `page.route`, and every other request is aborted, so nothing reaches the network.

Delayed content comes from the site's own script. The script holds the markup as a JSON string, so the filter's tokenizer never sees those elements. The page's `load` handler inserts that markup and then sets `data-delayed="done"` on `<html>`. The runner waits for that one signal, so the checks use no timers.

Every page runs in two fresh browser contexts:

| profile | viewport | input |
|---|---|---|
| desktop | 1366×768 | mouse click, mouse-wheel scroll gesture |
| touch | 390×844, `isMobile`, `hasTouch`, scale 3 | tap, raw touch-event swipe |

Synthesized touch scroll gestures do not scroll the headless shell. Raw `Input.dispatchTouchEvent` events do, so the touch profile swipes with those.

## What is checked

| check | asserted |
|---|---|
| probes with `hidden` | the element (or an ancestor) is not rendered |
| probes with `visible` | the element renders |
| tab order | Tab from the top reaches exactly the listed ids, skipping focusable content inside hidden ads and leaving the page after the last stop |
| controls | each control is the hit target at its centre and works with the profile's pointer: buttons count one activation, inputs accept typing |
| scroll `scrolls` | the page moves under the profile's scroll input |
| page errors | no uncaught script errors |
| hydration | the page's own hydration check completed (fixtures with `hydrate`) |

Fixtures:

- `initial`: generic and site-specific selectors, plus a full-page fixed overlay. All are present at load and must be hidden. The controls under the overlay must work, and the page must scroll.
- `delayed`: the browser must hide the site-specific promo targeted by `:style(display: none !important;)` and the overlay above Read more, skip the overlay’s button during keyboard navigation and activate Read more by click or tap. A generic selector seen in the initial document must also work on later insertions. Delayed article text must remain visible.
- `generic-prototype`: the same delayed page with a test-only 1 KiB budget. All three generic rules fit, so the popup and second overlay must also disappear and Continue must work.
- `hydration` (#61): a server-rendered app whose own script checks the DOM node by node after parsing. It fails on an unexpected element inside the app and accepts extra nodes at the end of `<body>`, which models what two captured React pages showed. It is a simulation, not React, so it shows where the filter puts late CSS rather than how any framework behaves. A site-specific rule commits the edit early. The fixture supplies the body in a separate read so the filter flushes the head before it encounters the generic ads. It checks that their CSS appears at the end of the body. They must be hidden, the page must hydrate (`data-hydrated="done"`) without page errors, and its controls must work.
- `scroll-lock`: a hide-only style action hides the cookie wall. The separate `:style(overflow:auto!important)` rule is skipped and the site’s `body{overflow:hidden}` remains.

The production fixture reports the delayed generic popup, generic overlay, covered Continue button and locked scroll as diagnostics. A missing class or ID in the initial HTML still prevents injection of a simple generic selector. Complex selectors bypass that token check.

## Literal text matching experiment

Run `node scripts/has-text-study.mjs` with the Chromium settings above. This optional offline experiment for #54 runs outside CI. The proxy still skips `:has-text()`. The prototype takes one already parsed rule, `.card:has-text(Join now)`, and tests a case-sensitive substring of each card’s `textContent`. It rescans all cards after text or child changes. Attribute changes alone are outside the study.

Both desktop and touch Chromium hid the initial and delayed promotions and restored a card when its text changed. The same match hid a help button quoting the phrase and a sign-in button next to invisible text. Removing that hidden text restored sign-in by click and tap. A promotion with extra spaces escaped detection even though the rendered text read “Join now”.

The script times 100 batches of ten text edits, alternating runs with and without the observer. After one warmup pair it reports the median of nine runs per mode. One local run measured 0.2 ms without matching, 4.5–4.6 ms with 100 cards and 29.9–34.7 ms with 1,000 cards across the two profiles. These totals cover DOM edits and observer work in a microtask loop. They exclude setup, initial matching and paint. Touch emulation uses the same computer. Timings are diagnostic and vary by machine.

## Generic CSS experiment

Only the test harness promotes simple generic selectors into the head. It shares a byte budget across the network and personal layers in that order, skips exceptions, and stops at the first rule that would exceed the budget. The remaining rules still match streamed markup as usual. The budget covers uncompressed CSS declarations including selector text and newlines. Style tags, existing CSS and later matches are outside it.

```sh
BENCH_FILTER_LISTS=tmp/easylist.txt:tmp/easyprivacy.txt \
  go test . -run '^$' -bench '^BenchmarkGenericCSSBudget$' -benchmem
```

Omit the variable to use 10,000 synthetic selectors. The benchmark measures planning for `example.com` and reports the eligible and promoted rule counts. It excludes browser rendering and network transfer.

| Budget | EasyList + EasyPrivacy rules promoted (13,172 eligible) | CSS bytes | Delayed generic cases hidden, individual lists |
| --- | ---: | ---: | ---: |
| Production | 0 | 0 | 0/42 |
| 1 KiB | 24 | 977 | 13/42 |
| 4 KiB | 96 | 4,078 | 15/42 |
| 16 KiB | 373 | 16,358 | 26/42 |

The last column comes from a separate offline study on Chromium 161.0.8219.4. The December 30, 2026 snapshots covered chat, notifications, app banners, newsletters, social widgets, annoyances and cookie notices. Each list ran separately with six sampled simple generic rules. List order determines which rules fit. These results cannot predict coverage when lists are combined.

In the same study, both desktop and touch profiles hid 78/78 delayed site-specific cases, up from 0/78 before this change. All 120 initially present cases stayed hidden. The 36 simulated scroll locks persisted. The production change adds no client-side script.

For the EasyList snapshot, the 8,039 distinct host probes derived from domain prefixes before `##` had a median 47 bytes of simple site CSS, 228 bytes at the 95th percentile and a maximum of 2,714 bytes. Entity suffixes used `.com` for sampling. These are uncompressed rule bytes when no simple token matched previously, excluding the style wrapper. A page that otherwise would have been untouched now loses its original cache validators when the proxy adds site CSS. Exclusion-only rules retain their existing token checks.

## Scope

These are controlled fixtures, not live sites. They do not cover real devices, browser extensions, DNS-only filtering, TLS through the proxy or streaming responses. Those belong to the browser benchmark (`scripts/html-browser-bench.mjs`) or to the representative site checks in #51. The touch profile is emulated Chromium, not a phone.

## Website replay study, 30 December 2026

**Keep site-specific hiding enabled.** Across 80 paired replays of 20 public
pages, the change in [#60](https://github.com/andrioid/ublproxy/pull/60)
preserved the observed pointer, keyboard focus, scroll and menu outcomes.
WIRED was the only page with a match for the newly included selectors
at the 600 ms sampling point. The study supports
the scoped change. It gives little evidence for how often users will encounter
a delayed popup, and the generic CSS experiment remains test-only.

### What changed on WIRED

The original markup had no elements with the `ad-container` class. Page
scripts created three such containers. All three produced layout boxes before
the change and none did afterwards. In a separate check, disabling just the
new `.ad-container` rule on the same loaded page increased document height by
120 CSS pixels on desktop and 96 on touch. Restoring it restored the previous
height in both list configurations. The containers held no links, buttons or
inputs. This measured empty space in an offline replay with ad requests
blocked. It does not show how a live ad would render.

One touch replay with the cookie list showed five more links and five more
headings on the new version. Toggling the rule on the same page kept link
and heading counts stable. Treat the cross-load difference as inconclusive.

### Page usability

Each column counts outcomes per proxy version across both list configurations.
Click or tap success, the tag name focused by Tab and whether the window
moved agreed within each pair. The distance moved varied in 34 pairs.

| Check | Desktop | Touch |
| --- | ---: | ---: |
| Nonempty page text | 40/40 | 40/40 |
| Link received the click or tap | 40/40 | 36/40 |
| One Tab press focused a control or link | 40/40 | 40/40 |
| Window moved after wheel or swipe | 36/40 | 34/40 |
| At least one uncaught page error | 22/40 | 22/40 |
| Observed CSP violation events | 0 | 0 |

- The pointer check picked the first visible link with a reachable center
  in the viewport. It intercepted the click before navigation. Speedtest and
  Good Food lacked a qualifying touch link in the image-free filtered runs.
  After adding its logo image, the Good Food home link was reachable in
  the original, CSS-only, stripped-only and fully filtered versions.
- CNN and OpenStreetMap did not scroll the window in either layout. Mozilla
  did not scroll on touch. The same outcomes occurred without filtering.
  A fixed-height view or inner scroll area can also explain this result.
- Separate replays tried the first visible button marked with
  `aria-expanded="false"` on BBC, CNN, The Independent, The Verge,
  Tom’s Hardware, CNET, WIRED, ESPN, MDN, IKEA and OpenStreetMap. Of 44 paired checks, 14 expanded, 10 received
  input without reporting expansion, six could not be activated and 14 had
  no visible candidate. BBC and CNET expanded on both layouts. WIRED, MDN
  and OpenStreetMap expanded on touch. All eight expansions with an
  `aria-controls` target exposed a visible panel. No expansion result changed.
- The first 100 characters of each recorded uncaught page error agreed within
  each pair. The limited asset set caused fetch failures. Two pages
  exhibited additional React errors under both proxy versions.

### Isolating the hydration errors

The first comparison removed only the first injected stylesheet and
misattributed the errors to script removal. The corrected run accounted for
all seven injected styles on WIRED and all four on Good Food. Removing them
from the filtered document yielded exactly the original HTML with one or
two external script elements respectively replaced by comments.

With EasyList and EasyPrivacy and the Good Food logo available, the following
uncaught error counts held in both layouts. The blocked scripts remained
unavailable in every variant.

| Document variant | WIRED | Good Food |
| --- | ---: | ---: |
| Original HTML | 0 | 1 |
| Replace blocked scripts with comments only | 0 | 1 |
| Keep original script tags and inject all filter CSS | 19 | 16 |
| Normal filtered HTML | 19 | 16 |
| Empty inert scripts instead of comments, same CSS | 19 | 16 |
| Move all injected styles to the end of the head | 0 | 1 |
| Move only late styles to the end of the body | 0 | 1 |

The last two variants retained the script replacements. Moving the same
styles out of the application’s element sequence eliminated React
[#418](https://react.dev/errors/418) and [#423](https://react.dev/errors/423).
The remaining Good Food error was a failed fetch. This isolates a placement
problem in these captures. It leaves open how to avoid showing ads during
streaming, tracked in [#61](https://github.com/andrioid/ublproxy/issues/61).

### Additional selector probes and size

After collecting page observations, the runner appended temporary elements
for newly included simple class or ID selectors with no existing match,
one at a time. It checked computed display and removed each probe. These
are artificial elements. Counts include repeated selectors across pages
and the two configurations overlap.

| Lists | Pages with probes | Desktop hidden before → after | Touch hidden before → after | Median HTML change | Largest increase |
| --- | ---: | ---: | ---: | ---: | ---: |
| EasyList + EasyPrivacy | 14 | 1 → 46 of 46 | 0 → 46 of 46 | +55.5 B | +363 B |
| Same plus EasyList Cookie | 17 | 2 → 77 of 77 | 1 → 77 of 77 | +137.5 B | +713 B |

Size changes compare decoded HTML bodies, including style wrappers.
Recompressing each body with Go's default gzip gave median differences of
+8 and +18 bytes respectively. These are local size estimates. The study
did not measure over-the-wire latency, cache hit rates or origin load.

### Sample and procedure

The sample deliberately favors sites with domain-specific filters. It also
includes reference and utility pages as controls. The following are the
final page locations after redirects. A slash denotes the home page.

| Category | Captured locations |
| --- | --- |
| News | `www.theguardian.com/international`, `www.bbc.com/news`, `edition.cnn.com/`, `www.independent.co.uk/` |
| Technology | `www.theverge.com/`, `www.tomshardware.com/`, `www.howtogeek.com/`, `global.techradar.com/da-dk`, `www.cnet.com/`, `www.wired.com/`, `news.ycombinator.com/` |
| Sports, shopping and food | `www.espn.com/`, `www.ikea.com/us/en/`, `www.bbcgoodfood.com/` |
| Reference and tools | `www.wikihow.com/Main-Page`, `en.wikipedia.org/wiki/Web_browser`, `developer.mozilla.org/en-US/`, `www.speedtest.net/`, `www.openstreetmap.org/`, `www.mozilla.org/en-US/` |

Twenty other requests returned an access restriction, challenge or non-200
response. They were excluded from the denominator. The excluded sites were
Reuters, Ars Technica, PCMag, Forbes, IMDb, AccuWeather, Weather.com,
Allrecipes, eBay, Stack Overflow, Reddit, The New York Times, Daily Mail,
USA Today, Etsy, Booking.com, Skyscanner, Timeanddate, W3Schools and Britannica.

To repeat the comparison with fresh captures:

1. Fetch signed-out HTTPS documents once. Keep the final URL, decoded HTML,
   content type and CSP headers. Use one shared URL cache for HTTPS stylesheet
   links and external scripts whose paths end in `.css` and `.js` respectively.
   Keep the first 80 distinct URLs per page in source order with CSS first.
   Allow the final page host plus `assets.guim.co.uk`, `static.files.bbci.co.uk`,
   `static.bbci.co.uk`, `vanilla.futurecdn.net`, `search-api.fie.futurecdn.net`,
   `static0.howtogeekimages.com`, `www.techradar.com`, `a.espncdn.com` and
   `r.cdnst.net`. This run saved 430 page resources (429 distinct URLs). Keep captures in `tmp/`.
   Page content and build assets change, so fresh results will vary.
2. Use the [pinned snapshots](internal/blocklist/testdata/compat/snapshots.txt)
   in the combinations above. Run each document through the guest
   `applyElementHiding` path at `a015e73` and with `html_stream.go` from
   `4b7c4d6` substituted using a Go test overlay. Use the final hostname
   and pass the resulting CSP headers to the browser. The previous path
   ignores the new selector scope metadata.
3. Replay each pair in fresh Chromium contexts using the desktop and touch
   profiles above, with default device scale for the study. This run used
   Chromium 161.0.8219.4. Serve the captured document at its original URL
   and fulfill only cached script and stylesheet GETs. Block service
   workers, WebSockets and all other requests. Also replay the unfiltered
   documents once per layout as controls.
4. Sample text, controls and selector matches 600 ms after load. Test the
   pointer and keyboard, then check window movement 250 ms after scroll
   input. Record the synthetic probes separately. For expandable controls,
   use fresh contexts and read the state 500 ms after activation.

The captures share one HTML response across layouts. They do not cover
mobile-specific server responses, physical devices, Firefox, WebKit,
authenticated flows, live third-party scripts or complete network filtering.
Offline replay isolates changes to the HTML filter. The deterministic
fixtures above remain the repeatable regression checks.
