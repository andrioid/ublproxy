// Offline browser fixtures for hiding and page usability. Pages come
// from TestBrowserCompatFixtureFile (browser_fixtures_test.go), filtered by
// the HTML filter. Only generic-prototype adds test-only CSS. Other requests are aborted so nothing
// reaches the network. Each page runs in a desktop and a touch Chromium
// profile and is checked for initial and delayed hiding, focus order,
// usable controls and scrolling. See BROWSER_FIXTURES.md.
//
// Known limitations (expect "limitation") are reported as diagnostics and
// never fail the run, whichever way they turn out.
//
// Environment, as for the other browser scripts: PLAYWRIGHT_MODULE,
// CHROMIUM_EXECUTABLE, GO_BINARY (all optional).
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {resolve} from 'node:path';

// A relative scratch path keeps Chromium's socket names short (see network-review.mjs).
const scratch = 'tmp/.browser-fixtures'; await mkdir(scratch, {recursive: true}); process.env.TMPDIR = scratch;
const out = 'tmp/browser-fixtures'; await mkdir(out, {recursive: true});
await mkdir('tmp/.go-tmp', {recursive: true}); process.env.GOTMPDIR = resolve('tmp/.go-tmp');
// A CommonJS module path (playwright-core/index.js) imports as a default export.
const pw = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const {chromium} = pw.chromium ? pw : pw.default;
execFileSync(process.env.GO_BINARY || 'go', ['test', '.', '-run', '^TestBrowserCompatFixtureFile$', '-count=1'],
  {stdio: 'inherit', env: {...process.env, BROWSER_COMPAT_FIXTURES: out + '/fixtures.json'}});
const fixtures = JSON.parse(await readFile(out + '/fixtures.json', 'utf8'));

const profiles = {
  desktop: {viewport: {width: 1366, height: 768}},
  touch: {viewport: {width: 390, height: 844}, isMobile: true, hasTouch: true, deviceScaleFactor: 3},
};
const failures = [], diagnostics = [], results = [];
const fail = (id, msg) => failures.push(`${id}: ${msg}`);

// rendered: the element (or an ancestor) is not display:none and is visible.
const inspect = (page, sel) => page.evaluate(sel => {
  const el = document.querySelector(sel);
  if (!el) return {present: false, rendered: false};
  return {present: true, rendered: el.getClientRects().length > 0 && getComputedStyle(el).visibility === 'visible'};
}, sel);
// hitTarget: the control is what a pointer at its centre reaches.
const hitTarget = (page, id) => page.evaluate(id => {
  const el = document.getElementById(id);
  el.scrollIntoView({block: 'center'});
  const r = el.getBoundingClientRect();
  return r.width > 0 && document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === el;
}, id);
const frame = page => page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));

const browser = await chromium.launch({headless: true, executablePath: process.env.CHROMIUM_EXECUTABLE});
try {
  for (const [profile, options] of Object.entries(profiles)) {
    for (const fx of fixtures) {
      const id = `${profile} ${fx.name}`;
      const context = await browser.newContext(options);
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', e => errors.push(e.message));
      await page.route('**/*', route => route.request().url() === 'https://example.com/'
        ? route.fulfill({status: 200, headers: {'content-type': 'text/html; charset=utf-8'}, body: fx.body})
        : route.abort());
      await page.goto('https://example.com/', {waitUntil: 'load'});
      // The page's load handler inserts delayed content and then sets this.
      if (fx.delayed) await page.waitForFunction(() => document.documentElement.dataset.delayed === 'done');
      // #61: the page's hydration check ran and found its server DOM intact.
      if (fx.hydrate && await page.evaluate(() => document.documentElement.dataset.hydrated) !== 'done') fail(id, 'page did not hydrate');
      const r = {profile, fixture: fx.name, probes: {}, limitedControls: {}};

      for (const p of fx.probes) {
        const s = await inspect(page, p.selector);
        r.probes[p.selector] = s;
        if (!s.present) fail(id, `${p.selector} is missing`);
        else if (p.expect === 'hidden' && s.rendered) fail(id, `${p.when} ${p.selector} is shown`);
        else if (p.expect === 'visible' && !s.rendered) fail(id, `${p.when} ${p.selector} is hidden`);
        else if (p.expect === 'limitation') diagnostics.push({id, what: `${p.when} ${p.selector}`, observed: s.rendered ? 'shown' : 'hidden', note: p.note});
      }

      // Focus: Tab from the top reaches the expected controls in order and
      // never lands inside hidden content.
      await page.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
      r.tabOrder = [];
      for (let i = 0; i < fx.tabOrder.length; i++) {
        await page.keyboard.press('Tab');
        r.tabOrder.push(await page.evaluate(() => document.activeElement?.id || document.activeElement?.tagName));
      }
      if (r.tabOrder.join() !== fx.tabOrder.join()) fail(id, `tab order ${r.tabOrder} want ${fx.tabOrder}`);

      // A trailing control inside an incorrectly exposed overlay would
      // pass the prefix check above. The next Tab should leave the page.
      await page.keyboard.press('Tab');
      const trailing = await page.evaluate(() => {
        const el = document.activeElement;
        return el && el !== document.body ? el.id || el.tagName : null;
      });
      if (trailing) fail(id, `unexpected trailing tab stop ${trailing}`);

      // Controls: not covered, and they work with the profile's pointer.
      for (const c of fx.controls) {
        if (!await hitTarget(page, c.id)) { fail(id, `#${c.id} is covered`); continue; }
        const sel = '#' + c.id;
        if (profile === 'touch') await page.tap(sel, {timeout: 2000}); else await page.click(sel, {timeout: 2000});
        if (c.kind === 'input') {
          await page.keyboard.type('ublproxy');
          if (await page.inputValue(sel) !== 'ublproxy') fail(id, `${sel} did not accept typing`);
        } else if (await page.getAttribute(sel, 'data-clicks') !== '1') fail(id, `${sel} did not activate`);
      }
      for (const c of fx.limitedControls || []) {
        const usable = await hitTarget(page, c.id);
        r.limitedControls[c.id] = usable;
        diagnostics.push({id, what: `#${c.id} reachable`, observed: usable ? 'yes' : 'no', note: c.note});
      }

      // Scrolling with the profile's own input: a wheel or a touch swipe.
      if (fx.scroll) {
        await page.evaluate(() => scrollTo(0, 0));
        const cdp = await context.newCDPSession(page);
        const {width, height} = options.viewport, x = width / 2;
        if (profile === 'touch') {
          // Synthesized touch gestures do not scroll the headless shell;
          // raw touch events do, like a finger swipe.
          const touch = (type, y) => cdp.send('Input.dispatchTouchEvent', {type, touchPoints: y ? [{x, y}] : []});
          await touch('touchStart', height * 0.7);
          for (let y = height * 0.7 - 40; y >= height * 0.25; y -= 40) await touch('touchMove', y);
          await touch('touchEnd');
        } else {
          await cdp.send('Input.synthesizeScrollGesture', {x, y: height / 2, yDistance: -400, gestureSourceType: 'mouse'});
        }
        await frame(page);
        r.scrollY = await page.evaluate(() => scrollY);
        if (fx.scroll === 'scrolls' && !(r.scrollY > 0)) fail(id, 'page did not scroll');
        if (fx.scroll === 'limitation') diagnostics.push({id, what: 'scroll', observed: r.scrollY > 0 ? 'scrolls' : 'locked', note: fx.scrollNote});
      }

      r.errors = errors;
      if (errors.length) fail(id, `page errors ${JSON.stringify(errors)}`);
      results.push(r);
      await context.close();
    }
  }
} finally {
  await browser.close();
  await writeFile(out + '/results.json', JSON.stringify({version: browser.version(), results, diagnostics, failures}, null, 1));
}

const rows = diagnostics.map(d => `| ${d.id} | ${d.what} | ${d.observed} | ${d.note} |`).join('\n');
const summary = `# Browser fixtures\n\nChromium ${browser.version()}: ${results.length} page runs, ${failures.length} failures.\n\n` +
  `Known limitations (diagnostics, not asserted):\n\n| run | check | observed | note |\n|---|---|---|---|\n${rows}\n`;
await writeFile(out + '/summary.md', summary);
console.log(summary);
if (failures.length) { console.error(failures.join('\n')); process.exit(1); }
