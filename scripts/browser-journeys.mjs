// Driven by runBrowserJourney. Each run gets a fresh browser and local servers.
import assert from 'node:assert/strict';
import {mkdir} from 'node:fs/promises';

const [journey, mode, address] = process.argv.slice(2);
const {chromium} = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const scratch = 'tmp/.browser-journeys';
await mkdir(scratch, {recursive: true});
process.env.TMPDIR = scratch;

const direct = mode === 'direct';
const routes = direct ? `MAP *.test ${address}, MAP * ~NOTFOUND` : 'MAP * ~NOTFOUND, EXCLUDE 127.0.0.1';
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_EXECUTABLE,
  proxy: direct ? undefined : {server: 'http://' + address},
  args: [...(direct ? ['--no-proxy-server'] : []), '--disable-background-networking', '--disable-quic', '--host-resolver-rules=' + routes],
});
try {
  // Only the local test origins and the proxy's ephemeral CA are used here.
  const page = await browser.newPage({ignoreHTTPSErrors: true});
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on('pageerror', err => errors.push(err.message));
  if (journey === 'signin') await signIn(page);
  else if (journey === 'checkout') await checkout(page);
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
