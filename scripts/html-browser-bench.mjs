// #46: local browser benchmark, direct vs through a real intercepting
// ublproxy. Everything is local: the origin, the proxies and the pages come
// from TestBrowserBenchServer (browser_bench_test.go), and Chromium reaches
// only those. Results go to tmp/html-browser-bench/<label>/.
//
// Each trial uses a fresh browser context (empty cache) for the cold load,
// then a second page in that context for the warm load. Cache states are
// checked, not assumed: the script fails if a cold load hits the cache or a
// warm load misses where it should hit. Waits are on browser events (load,
// paint entries), never on timers. Timing numbers are reported, not asserted.
//
// Environment: PLAYWRIGHT_MODULE, CHROMIUM_EXECUTABLE, GO_BINARY (optional),
// BENCH_TRIALS (default 5), BENCH_LABEL (default "branch"),
// BENCH_MODES (comma list, default all), BENCH_STAGE_MS (origin pacing),
// BENCH_EXPECT_REFETCH (0 for builds without the 304 refetch, such as main).
import {mkdir, readFile, writeFile, rm, watch} from 'node:fs/promises';
import {existsSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';

const label = process.env.BENCH_LABEL || 'branch';
const trials = Number(process.env.BENCH_TRIALS || 5);
const out = resolve('tmp/html-browser-bench', label);
await mkdir(out, {recursive: true});
// Relative scratch keeps Chromium's socket paths short (see network-review.mjs).
const scratch = 'tmp/.html-browser-bench'; await mkdir(scratch, {recursive: true}); process.env.TMPDIR = scratch;
await mkdir('tmp/.go-tmp', {recursive: true}); process.env.GOTMPDIR = resolve('tmp/.go-tmp');
const {chromium} = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');

const configPath = resolve(out, 'servers.json');
await rm(configPath, {force: true});
const server = spawn(process.env.GO_BINARY || 'go', ['test', '.', '-run', '^TestBrowserBenchServer$', '-count=1', '-timeout', '70m'],
  {stdio: ['ignore', 'inherit', 'inherit'], env: {...process.env, BENCH_CONFIG: configPath}});
const serverExit = new Promise(res => server.on('exit', code => res(code)));
// Wait for the server's address file: a file event, not a poll.
{
  const ac = new AbortController();
  const ready = (async () => { for await (const _ of watch(out, {signal: ac.signal})) if (existsSync(configPath)) return; })().catch(() => {});
  if (!existsSync(configPath)) await Promise.race([ready, serverExit.then(code => { throw new Error('bench server exited: ' + code); })]);
  ac.abort();
}
let cfg;
for (;;) { try { cfg = JSON.parse(await readFile(configPath, 'utf8')); break; } catch { await new Promise(r => setImmediate(r)); } }
const counts = async () => (await fetch(cfg.control + '/counts')).json();

const variants = ['fast-nomatch', 'staged-nomatch', 'staged-early', 'staged-late', 'cacheable', 'revalidated', 'revalidated-nomatch'];
const allModes = {
  direct: [`--host-resolver-rules=MAP bench.test ${cfg.origin}, MAP ads.bench.test ${cfg.origin}`],
  'proxy-empty': [`--proxy-server=http://${cfg.proxies['empty']}`],
  'proxy-filter-simple': [`--proxy-server=http://${cfg.proxies['filter-simple']}`],
  'proxy-filter-list': [`--proxy-server=http://${cfg.proxies['filter-list']}`],
};
const modes = (process.env.BENCH_MODES || Object.keys(allModes).join(',')).split(',');

async function measure(context, url) {
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  const reqs = new Map();
  cdp.on('Network.requestWillBeSent', e => reqs.set(e.requestId, {url: e.request.url, type: e.type, cached: false, bytes: 0, status: 0}));
  cdp.on('Network.requestServedFromCache', e => { const r = reqs.get(e.requestId); if (r) r.cached = true; });
  cdp.on('Network.responseReceived', e => { const r = reqs.get(e.requestId); if (r) { r.status = e.response.status; r.etag = Object.entries(e.response.headers).find(([k]) => k.toLowerCase() === 'etag')?.[1]; if (e.response.fromDiskCache || e.response.fromPrefetchCache) r.cached = true; } });
  cdp.on('Network.loadingFinished', e => { const r = reqs.get(e.requestId); if (r) r.bytes = e.encodedDataLength; });
  cdp.on('Network.loadingFailed', e => { const r = reqs.get(e.requestId); if (r) r.failed = e.errorText; });
  await cdp.send('Network.enable');
  await counts(); // reset
  await page.goto(url, {waitUntil: 'load'});
  const m = await page.evaluate(async () => {
    // LCP entries are buffered; the observer reports them right away.
    const lcp = await new Promise(res => new PerformanceObserver(l => { const e = l.getEntries(); res(e[e.length - 1].startTime); }).observe({type: 'largest-contentful-paint', buffered: true}));
    const nav = performance.getEntriesByType('navigation')[0];
    const hero = document.querySelector('img.hero');
    const late = document.querySelector('.ad-late');
    return {
      ttfb: nav.responseStart - nav.startTime,
      fcp: performance.getEntriesByName('first-contentful-paint')[0]?.startTime,
      lcp,
      load: nav.loadEventStart - nav.startTime,
      visible: {h1: document.querySelector('h1.hero-title')?.textContent, hero: hero?.complete && hero.naturalWidth > 0, paragraphs: document.querySelectorAll('p.article').length},
      lateAdShown: late ? getComputedStyle(late).display !== 'none' : null,
      adScript: window.adLoaded === true,
    };
  });
  const origin = await counts();
  await page.close();
  const list = [...reqs.values()];
  const doc = list.find(r => r.type === 'Document');
  return {...m, requests: list.length, cachedRequests: list.filter(r => r.cached).length,
    bytes: list.reduce((n, r) => n + r.bytes, 0), docCached: doc?.cached, docStatus: doc?.status, docETag: doc?.etag,
    subCached: Object.fromEntries(list.filter(r => r.type !== 'Document').map(r => [new URL(r.url).pathname, r.cached])),
    origin, originRequests: Object.values(origin).reduce((a, b) => a + b, 0)};
}

const docKey = (v, cond) => `bench.test /page/${v} ${cond}`;
const samples = [];
const problems = [];
const check = (ok, msg) => { if (!ok) problems.push(msg); };
try {
  for (const mode of modes) {
    const browser = await chromium.launch({headless: true, executablePath: process.env.CHROMIUM_EXECUTABLE,
      args: [`--ignore-certificate-errors-spki-list=${cfg.spki.join(',')}`, ...allModes[mode]]});
    try {
      for (const variant of variants) {
        for (let trial = 0; trial < trials; trial++) {
          const context = await browser.newContext();
          const url = `https://bench.test/page/${variant}`;
          const cold = await measure(context, url);
          const warm = await measure(context, url);
          await context.close();
          for (const [cache, s] of [['cold', cold], ['warm', warm]]) {
            samples.push({label, mode, variant, cache, trial, ...s, revalidations: cache === 'warm' ? warm.origin[docKey(variant, 'cond')] || 0 : 0});
            const id = `${mode} ${variant} ${cache} #${trial}`;
            check(s.visible.h1 === 'A local benchmark article' && s.visible.hero && s.visible.paragraphs === 40, `${id}: visible content differs ${JSON.stringify(s.visible)}`);
          }
          const id = `${mode} ${variant} #${trial}`;
          check(cold.cachedRequests === 0, `${id}: cold load used the cache`);
          check(warm.subCached['/site.css'] && warm.subCached['/hero.png'], `${id}: warm load missed the cache for subresources ${JSON.stringify(warm.subCached)}`);
          // BENCH_EXPECT_REFETCH=0 for builds without the #46 one-time refetch (main).
          const filtering = mode.startsWith('proxy-filter') && process.env.BENCH_EXPECT_REFETCH !== '0';
          if (variant === 'cacheable') {
            check(warm.docCached && !warm.origin[docKey(variant, 'uncond')] && !warm.origin[docKey(variant, 'cond')], `${id}: cacheable page not served from cache when warm`);
          } else if (variant.startsWith('revalidated')) {
            // The browser revalidates only if the cold response kept the
            // origin's validator; an edited page has none and is refetched
            // in full. Through filtering proxies a 304 triggers one refetch.
            const cond = warm.origin[docKey(variant, 'cond')] || 0, uncond = warm.origin[docKey(variant, 'uncond')] || 0;
            if (cold.docETag) check(cond === 1 && uncond === (filtering ? 1 : 0), `${id}: kept validator, want 1 conditional and ${filtering ? 1 : 0} refetch, origin saw ${JSON.stringify(warm.origin)}`);
            else check(cond === 0 && uncond === 1, `${id}: no validator, want one full fetch, origin saw ${JSON.stringify(warm.origin)}`);
          } else {
            check(warm.origin[docKey(variant, 'uncond')] === 1 && !warm.docCached, `${id}: no-store page reused`);
          }
          check(cold.origin[docKey(variant, 'uncond')] === 1, `${id}: cold document fetched ${cold.origin[docKey(variant, 'uncond')]} times`);
        }
      }
    } finally { await browser.close(); }
  }
} finally {
  await fetch(cfg.control + '/quit').catch(() => {});
  await serverExit;
  await writeFile(resolve(out, 'samples.json'), JSON.stringify(samples, null, 1));
}

// Summary: medians with interquartile range over trials.
const q = (xs, p) => { const s = [...xs].sort((a, b) => a - b); const i = (s.length - 1) * p; const lo = Math.floor(i); return s[lo] + (s[Math.ceil(i)] - s[lo]) * (i - lo); };
const fmt = (xs, d = 0) => `${q(xs, .5).toFixed(d)} (${q(xs, .25).toFixed(d)}–${q(xs, .75).toFixed(d)})`;
const rows = [];
for (const variant of variants) for (const cache of ['cold', 'warm']) for (const mode of modes) {
  const s = samples.filter(x => x.mode === mode && x.variant === variant && x.cache === cache);
  if (!s.length) continue;
  rows.push(`| ${variant} | ${cache} | ${mode} | ${fmt(s.map(x => x.ttfb))} | ${fmt(s.map(x => x.fcp))} | ${fmt(s.map(x => x.lcp))} | ${fmt(s.map(x => x.load))} | ${fmt(s.map(x => x.bytes / 1024), 1)} | ${q(s.map(x => x.requests), .5)} | ${q(s.map(x => x.cachedRequests), .5)} | ${q(s.map(x => x.originRequests), .5)} | ${s[0].lateAdShown === null ? '–' : s.every(x => !x.lateAdShown) ? 'hidden' : 'shown'} |`);
}
const summary = `# Browser benchmark: ${label}\n\n${trials} trials per row. Times in ms from navigation start, KiB on the wire (CDP encodedDataLength, all requests); median (IQR).\n\n| page | cache | mode | TTFB | FCP | LCP | load | KiB | requests | from cache | origin requests | late ad |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n${rows.join('\n')}\n`;
await writeFile(resolve(out, 'summary.md'), summary);
console.log(summary);
if (problems.length) { console.error(problems.join('\n')); process.exit(1); }
