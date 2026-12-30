# Browser fixtures

Offline Chromium checks for #51. They test whether element hiding keeps pages usable on desktop and touch, both for content present at load and for content a site adds later. They relate to FLT-02 (hidden ads leave no placeholders) and BRW-02 (pages keep their own content and scripts).

## Running

From the repository root with Go 1.27, Node 24, `playwright-core` and a Chromium headless shell:

```sh
PLAYWRIGHT_MODULE=/path/to/playwright-core/index.js \
CHROMIUM_EXECUTABLE=/path/to/chrome-headless-shell \
node scripts/browser-fixtures.mjs
```

The environment variables are the same as for `scripts/html-csp-browser.mjs`. They are all optional: `PLAYWRIGHT_MODULE` defaults to `playwright`, `CHROMIUM_EXECUTABLE` to Playwright's own browser, and `GO_BINARY` to `go`. A CommonJS `index.js` path also works. A run takes a few seconds and writes to `tmp/browser-fixtures/`:

- `fixtures.json`: the filtered pages.
- `results.json`: per-run observations, diagnostics and failures.
- `summary.md`: the table of known limitations.

The script exits with 1 if any assertion fails.

`TestBrowserCompatFixtures` runs with `go test ./...`. Without a browser, it checks each fixture's premises:

- The filtered page contains the CSS needed for each expected hide.
- Controls, tab stops and the site's script survived filtering.
- Delayed markup does not appear in the HTML.

## How it works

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
- `delayed`: the browser must hide the site-specific promo and the overlay above Read more, skip the overlay’s button during keyboard navigation and activate Read more by click or tap. A generic selector seen in the initial document must also work on later insertions. Delayed article text must remain visible.
- `generic-prototype`: the same delayed page with a test-only 1 KiB budget. All three generic rules fit, so the popup and second overlay must also disappear and Continue must work.
- `hydration` (#61): a server-rendered app whose own script checks the DOM node by node after parsing. It fails on an unexpected element inside the app and accepts extra nodes at the end of `<body>`, which models what two captured React pages showed. It is a simulation, not React, so it shows where the filter puts late CSS rather than how any framework behaves. A site-specific rule commits the edit before the body, so the generic ads inside the app match late. They must be hidden, the page must hydrate (`data-hydrated="done"`) without page errors, and its controls must work.
- `scroll-lock`: the cookie wall disappears but the site’s `body{overflow:hidden}` remains.

The production fixture reports the delayed generic popup, generic overlay, covered Continue button and locked scroll as diagnostics. A missing class or ID in the initial HTML still prevents injection of a simple generic selector. Complex selectors bypass that token check.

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
