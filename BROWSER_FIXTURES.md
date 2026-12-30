# Browser fixtures

Offline Chromium checks for #51 A5. They test whether element hiding keeps pages usable on desktop and touch, both for content present at load and for content a site adds later. They relate to FLT-02 (hidden ads leave no placeholders) and BRW-02 (pages keep their own content and scripts).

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

- The page went through the production filter, and the initial selectors are in the injected CSS.
- Controls, tab stops and the site's script survived filtering.
- Delayed markup does not appear in the HTML.

## How it works

`compatFixtures` in `browser_fixtures_test.go` builds each page and filters it with `applyElementHiding` for `example.com`, through `filterPage`. `TestBrowserCompatFixtureFile` writes those pages to JSON when `BROWSER_COMPAT_FIXTURES` is set. Chromium serves each page from `page.route`, and every other request is aborted, so nothing reaches the network.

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

Fixtures:

- `initial`: generic and site-specific selectors, plus a full-page fixed overlay. All are present at load and must be hidden. The controls under the overlay must work, and the page must scroll.
- `delayed`: one inserted element whose class also appears at load must be hidden. Inserted site content must stay visible. The other inserted elements are known limitations.
- `scroll-lock`: a cookie wall is hidden, but the site's `body{overflow:hidden}` remains.

## Known limitations

Probes with `limitation`, `limitedControls` and scroll `limitation` are shown in the summary as diagnostics. They never fail the run, whichever way they turn out. When delayed hiding improves (#51 A6), the observed column changes from `shown` to `hidden` without any fixture edits.

On 900db64 with Chromium 161.0.8219.4, in both profiles:

| check | observed |
|---|---|
| delayed generic selector absent at load (`.late-popup`) | shown |
| delayed site-specific selector absent at load (`.late-promo`) | shown |
| delayed overlay (`.late-overlay`) | shown, and `#late-button` under it is unreachable |
| cookie wall hidden, site scroll lock left | locked |

For these simple class selectors, the filter uses tokens from the original HTML. A class that first appears after load misses that check. Complex selectors can still be injected without a token match.

## Scope

These are controlled fixtures, not live sites. They do not cover real devices, browser extensions, DNS-only filtering, TLS through the proxy or streaming responses. Those belong to the browser benchmark (`scripts/html-browser-bench.mjs`) or to #51 A7. The touch profile is emulated Chromium, not a phone.
