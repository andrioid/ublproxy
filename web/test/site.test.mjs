import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync, mkdirSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');

// SITE-03: the byte-for-byte diagram check must also work on Windows checkouts.
test('diagram SVG bytes survive checkout with core.autocrlf=true', (t) => {
  const tmp = new URL('../tmp/', root);
  mkdirSync(tmp, { recursive: true });
  const fixture = mkdtempSync(fileURLToPath(new URL('diagram-checkout-', tmp)));
  t.after(() => rmSync(fixture, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', args, { cwd: fixture, stdio: 'pipe' });
  const diagrams = readdirSync(new URL('public/', root)).filter(name => /^arch-.*\.svg$/.test(name));
  assert.ok(diagrams.length > 0);
  mkdirSync(join(fixture, 'web/public'), { recursive: true });
  writeFileSync(join(fixture, '.gitattributes'), readFileSync(new URL('../.gitattributes', root)));
  // An unprotected text file proves checkout conversion is actually enabled.
  writeFileSync(join(fixture, 'probe.txt'), 'conversion control\n');
  for (const name of diagrams) {
    writeFileSync(join(fixture, 'web/public', name), readFileSync(new URL(`public/${name}`, root)));
  }
  git('init', '--quiet');
  git('-c', 'core.autocrlf=false', 'add', '--', '.gitattributes', 'probe.txt', 'web/public');
  const checkout = join(fixture, 'checkout').replaceAll('\\', '/') + '/';
  git('-c', 'core.autocrlf=true', 'checkout-index', '--all', `--prefix=${checkout}`);
  assert.equal(readFileSync(join(checkout, 'probe.txt'), 'utf8'), 'conversion control\r\n');
  const changed = diagrams.filter(name => !readFileSync(join(checkout, 'web/public', name))
    .equals(readFileSync(new URL(`public/${name}`, root))));
  assert.deepEqual(changed, [], 'diagram bytes changed during autocrlf checkout');
});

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

// SITE-01: compare the text visitors see on GitHub and on the deployed site.
test('six ad blockers share a compact matrix and choice guide', () => {
  const html = read('dist/index.html').match(/<section [^>]*id="comparison"[^>]*>([\s\S]*?)<\/section>/)[1];
  const md = read('../README.md').replaceAll('\r\n', '\n').split('## How we compare\n')[1]?.split('\n## ')[0];
  assert.ok(md, 'README comparison');
  const products = ['ublproxy', 'Privaxy', 'uBlock Origin', 'Brave Shields', 'Pi-hole', 'AdGuard Home'];
  const tables = [...html.matchAll(/<table\b[^>]*>([\s\S]*?)<\/table>/g)].map(([, table]) =>
    [...table.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/g)].map(([, tr]) =>
      [...tr.matchAll(/<t[hd]\b[^>]*>([\s\S]*?)<\/t[hd]>/g)].map(([, cell]) =>
        cell.replace(/<[^>]+>/g, '').trim())));
  assert.equal(tables.length, 2);
  const [matrix, guide] = tables;
  assert.deepEqual(matrix[0].slice(1), products);
  assert.deepEqual(guide.slice(1).map(row => row[0]), products);
  assert.deepEqual(matrix.filter(r => r.length === 1).flat(), ['Filtering', 'Coverage', 'Management', 'Trade-offs']);
  for (const row of matrix) {
    if (row.length === 1) continue;
    assert.equal(row.length, 7);
    assert.ok(row[0].split(/\s+/).length <= 4);
    for (const value of row.slice(1)) assert.ok(value && value.split(/\s+/).length <= 3, value);
  }
  assert.equal(matrix.find(row => row[0] === 'Custom lists')[2], 'Unverified');
  for (const content of [html, md]) assert.ok(content.includes('Privaxy supports custom rules'));
  const rows = md.split('\n').filter(line => /^\|/.test(line) && !/^\|[ :|-]+$/.test(line))
    .map(line => line.slice(1, -1).split('|').map(cell =>
      cell.trim().replaceAll('**', '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')).filter(Boolean));
  assert.deepEqual([...matrix, ...guide], rows);
  assert.doesNotMatch(html.split('</table>')[0], /<a /, 'no links hidden behind the frozen feature column');
  assert.match(html, /scope="rowgroup"/);
  assert.match(html, /scope="row"/);
  for (const content of [html, md]) {
    for (const term of ['URL paths', 'Personal rules', 'CA required', 'DNS', 'HTTPS']) assert.ok(content.includes(term), term);
  }
});

test('Pages builds the static artifact and checks PRs without deploying them', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/pages.yml', import.meta.url), 'utf8');
  assert.match(workflow, /pull_request:/);
  assert.equal(workflow.match(/paths: \[README\.md,/g)?.length, 2, 'README edits trigger Pages checks and builds');
  assert.match(workflow, /npm ci/);
  assert.match(workflow, /npm test/);
  assert.match(workflow, /path: web\/dist/);
  assert.match(workflow, /needs: build/);
  assert.match(workflow, /github.event_name != 'pull_request'/);
  assert.match(read('astro.config.mjs'), /output: 'static'/);
  assert.match(read('astro.config.mjs'), /base: '\/ublproxy'/);
});
