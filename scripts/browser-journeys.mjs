// Driven by runBrowserJourney. Each run gets a fresh browser and local servers.
import assert from 'node:assert/strict';
import {mkdir, readFile} from 'node:fs/promises';

const [journey, mode, address, pins] = process.argv.slice(2);
const {chromium} = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const scratch = 'tmp/.browser-journeys';
await mkdir(scratch, {recursive: true});
process.env.TMPDIR = scratch;

const direct = mode === 'direct';
const routes = direct ? `MAP *.test ${address}, MAP * ~NOTFOUND` : 'MAP * ~NOTFOUND, EXCLUDE 127.0.0.1';
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_EXECUTABLE,
  proxy: direct ? undefined : {server: 'http://' + address},
  args: [
    '--ignore-certificate-errors-spki-list=' + pins,
    ...(direct ? ['--no-proxy-server'] : []),
    '--disable-background-networking',
    '--disable-quic',
    '--host-resolver-rules=' + routes,
  ],
});
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on('pageerror', err => errors.push(err.message));
  if (journey === 'signin') await signIn(page);
  else if (journey === 'checkout') await checkout(page);
  else if (journey === 'downloads') await downloads(page);
  else if (journey === 'media') await media(page);
  else throw new Error('Unknown journey ' + journey);
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}

async function signIn(page) {
  await page.goto('https://shop.test/');
  await page.getByRole('link', {name: 'Sign in'}).click();
  assert.equal(new URL(page.url()).origin, 'https://identity.test');
  await page.getByRole('button', {name: 'Continue as Alex'}).click();
  for (const visit of ['return', 'reload']) {
    if (visit === 'reload') await page.reload();
    await page.waitForLoadState('load');
    assert.equal(page.url(), 'https://shop.test/account');
    assert.ok(await page.getByRole('heading', {name: 'Welcome, Alex'}).isVisible());
    assert.equal(await page.evaluate(() => window.visitRecorded === true), mode !== 'filtered');
  }
}

async function checkout(page) {
  await page.goto('https://shop.test/checkout');
  await page.getByRole('button', {name: 'Check out'}).click();
  assert.equal(page.url(), 'https://payments.test/pay');
  await page.getByRole('button', {name: 'Pay $12.50'}).click();
  for (const visit of ['return', 'reload']) {
    if (visit === 'reload') await page.reload();
    assert.equal(page.url(), 'https://shop.test/receipt');
    await page.getByRole('heading', {name: 'Paid $12.50'}).waitFor({state: 'visible'});
  }
}

async function downloads(page) {
  await page.goto('https://shop.test/downloads');
  for (const kind of ['Signed', 'Ordinary']) {
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', {name: kind + ' download'}).click(),
    ]);
    assert.equal(download.suggestedFilename(), 'example.txt');
    assert.equal(await readFile(await download.path(), 'utf8'), kind.toLowerCase() + ' download\n');
  }
}

async function media(page) {
  await page.goto('https://shop.test/watch');
  const frame = page.frame({name: 'player'});
  assert.equal(frame.url(), 'https://media.test/player');
  assert.equal(await frame.evaluate(() => window.visitRecorded === true), mode !== 'filtered');
  await verifyRevalidation(frame);
  await verifyRanges(frame);
  const player = page.frameLocator('iframe');
  await player.getByRole('button', {name: 'Play clip'}).click();
  await player.getByText('Playback complete', {exact: true}).waitFor();
}

async function verifyRanges(frame) {
  const clip = await readFile('testdata/clip.webm');
  const range = (value, validator) => frame.evaluate(async ([value, validator]) => {
    const headers = {Range: value};
    if (validator) headers['If-Range'] = validator;
    const r = await fetch('/clip.webm?probe', {headers, cache: 'no-store'});
    return {
      status: r.status,
      range: r.headers.get('Content-Range'),
      bytes: Array.from(new Uint8Array(await r.arrayBuffer())),
    };
  }, [value, validator]);
  assert.deepEqual(await range('bytes=10-29', '"clip"'), {
    status: 206, range: 'bytes 10-29/' + clip.length, bytes: [...clip.subarray(10, 30)],
  });
  assert.deepEqual(await range('bytes=10-29', '"stale"'), {
    status: 200, range: null, bytes: [...clip],
  });
  const invalid = await range('bytes=' + clip.length + '-');
  assert.equal(invalid.status, 416);
  assert.equal(invalid.range, 'bytes */' + clip.length);
}

async function verifyRevalidation(frame) {
  for (const title of ['First edition', 'First edition', 'Updated edition']) {
    const result = await frame.evaluate(async () => {
      const r = await fetch('/title');
      return [r.status, await r.text()];
    });
    assert.deepEqual(result, [200, title]);
  }
}
