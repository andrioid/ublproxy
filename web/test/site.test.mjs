import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');

// SITE-03, SITE-05: test the deployed artifact, not just Astro source markup.
test('Pages output preserves metadata, analytics, screenshots and diagrams', () => {
  const html = read('dist/index.html');
  for (const text of ['https://andrioid.github.io/ublproxy/', 'og:image',
    'twitter:card', 'application/ld+json', 'https://umami.andri.dk/script.js',
    '2e69db56-f2b2-4590-9c5a-e46f294c6c2c', 'data-lightbox']) {
    assert.ok(html.includes(text), text);
  }
  for (const name of readdirSync(new URL('public/', root))) {
    if (!/\.(svg|png)$/.test(name)) continue;
    assert.deepEqual(readFileSync(new URL(`dist/${name}`, root)),
      readFileSync(new URL(`public/${name}`, root)), name);
    assert.ok(html.includes(name), `homepage references ${name}`);
  }
  // Every local URL must survive the /ublproxy/ Pages prefix.
  for (const [, url] of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
    if (/^(https?:|#|data:)/.test(url)) continue;
    assert.ok(url.startsWith('/ublproxy/'), `base path: ${url}`);
    assert.ok(existsSync(new URL(`dist/${url.slice('/ublproxy/'.length)}`, root)), url);
  }
  const structured = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  assert.equal(JSON.parse(structured[1]).name, 'ublproxy');
});

// SITE-06: share-image source must also work without Google's font servers.
test('homepage and share image use licensed local weights 400–700', () => {
  for (const path of ['dist/index.html', 'dist/og-image.html']) {
    assert.doesNotMatch(read(path), /fonts\.(googleapis|gstatic)\.com/);
  }
  const css = readdirSync(new URL('dist/_astro/', root))
    .filter(name => name.endsWith('.css')).map(name => read(`dist/_astro/${name}`)).join('');
  const fontCSS = read('dist/fonts/fonts.css');
  assert.ok(css.length > 0, 'built stylesheet');
  assert.match(read('dist/index.html'), /fonts\/fonts\.css/);
  assert.match(read('dist/og-image.html'), /fonts\/fonts\.css/);
  for (const weight of [400, 500, 600, 700]) {
    assert.match(fontCSS, new RegExp(`font-weight:\\s*${weight}`));
  }
  for (const [, name] of fontCSS.matchAll(/url\(['"]?([^)'"\s]+)/g)) {
    const bytes = readFileSync(new URL(`dist/fonts/${name}`, root));
    assert.equal(bytes.subarray(0, 4).toString(), 'wOF2');
  }
  assert.match(read('dist/fonts/OFL.txt'), /SIL OPEN FONT LICENSE/);
});

// SITE-01: both entry points must cover each requested alternative and tradeoffs.
test('README and homepage compare the original, fork and addon approach', () => {
  const readme = readFileSync(new URL('../../README.md', import.meta.url), 'utf8');
  for (const content of [read('dist/index.html'), readme]) {
    for (const project of ['Barre/privaxy', 'joshrmcdaniel/privaxy', 'mitmproxy']) {
      assert.ok(content.includes(project), project);
    }
    for (const tradeoff of ['pinning', 'IP', 'addons']) assert.ok(content.includes(tradeoff), tradeoff);
  }
});

test('Pages builds the static artifact and checks PRs without deploying them', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/pages.yml', import.meta.url), 'utf8');
  assert.match(workflow, /pull_request:/);
  assert.match(workflow, /npm ci/);
  assert.match(workflow, /npm test/);
  assert.match(workflow, /path: web\/dist/);
  assert.match(workflow, /needs: build/);
  assert.match(workflow, /github.event_name != 'pull_request'/);
  assert.match(read('astro.config.mjs'), /output: 'static'/);
  assert.match(read('astro.config.mjs'), /base: '\/ublproxy'/);
});
