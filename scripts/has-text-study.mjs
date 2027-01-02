// #54: offline experiment only. A single literal rule, already split into selector and text.
import assert from 'node:assert/strict';
import {mkdir} from 'node:fs/promises';

process.env.TMPDIR = 'tmp/.has-text';
await mkdir(process.env.TMPDIR, {recursive: true});
const pw = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const {chromium} = pw.chromium ? pw : pw.default;

function install() {
  // .card:has-text(Join now). Watch text and child changes only.
  window.observeCards = () => {
    window.scans = 0;
    const scan = () => {
      window.scans++;
      for (const card of document.querySelectorAll('.card')) {
        card.toggleAttribute('data-match', card.textContent.includes('Join now'));
      }
    };
    const observer = new MutationObserver(scan);
    observer.observe(document.body, {subtree: true, childList: true, characterData: true});
    scan();
    return observer;
  };
}

// Keep setup, the first scan, assertions and Playwright calls outside the timed interval.
async function benchmark(size) {
  const samples = {control: [], matcher: []};
  for (let round = 0; round < 10; round++) {
    for (const mode of round % 2 ? ['control', 'matcher'] : ['matcher', 'control']) {
      document.body.innerHTML = '<div class="card">Article</div>'.repeat(size);
      const cards = document.querySelectorAll('.card');
      const observer = mode === 'matcher' ? window.observeCards() : null;
      const start = performance.now();
      for (let batch = 0; batch < 100; batch++) {
        for (let i = 0; i < 10; i++) {
          const index = (batch % 10) * 10 + i;
          cards[index].firstChild.data = (i + Math.floor(batch / 10)) % 2 ? 'Join now' : 'Read more';
        }
        await Promise.resolve(); // Deliver the mutation batch before the next edits.
      }
      const elapsed = performance.now() - start;
      observer?.disconnect();
      if (observer && window.scans !== 101) throw Error('unexpected number of scans');
      if (document.querySelectorAll('[data-match]').length !== (observer ? 50 : 0)) {
        throw Error('unexpected match count during benchmark');
      }
      if (round > 0) samples[mode].push(elapsed);
    }
  }
  const median = times => times.sort((a, b) => a - b)[4].toFixed(2);
  return {cards: size, controlMs: median(samples.control), matcherMs: median(samples.matcher)};
}

async function probe(page, touch) {
  await page.setContent(`<meta name="viewport" content="width=device-width">
    <style>[data-match] { display: none !important }</style>
    <div class="card" id="promo">Join <b>now</b> for free</div>
    <div class="card" id="spaced">Join    now</div>
    <div class="card" id="lower">join now</div>
    <div id="outside">Join now</div>
    <div class="card" id="account"><span hidden>Join now</span><button>Sign in</button></div>
    <div class="card" id="help"><button>What does Join now mean?</button></div>`);
  await page.evaluate(install);
  const activate = async () => {
    const button = page.locator('#account button');
    if (touch) await button.tap(); else await button.click();
  };
  await page.evaluate(() => {
    window.clicks = 0;
    document.querySelector('#account button').onclick = () => window.clicks++;
  });
  await activate();
  await page.evaluate(() => { window.matcher = window.observeCards(); });
  const hidden = () => page.evaluate(() => [...document.querySelectorAll('div')]
    .filter(el => !el.getClientRects().length).map(el => el.id));
  assert.deepEqual(await hidden(), ['promo', 'account', 'help']);
  assert.equal(await page.locator('#account button').isVisible(), false);
  assert.equal(await page.locator('#spaced').innerText(), 'Join now');
  await page.evaluate(() => {
    document.querySelector('#account span').remove();
    document.querySelector('#promo').firstChild.data = 'Leave ';
    document.body.insertAdjacentHTML('beforeend', '<div id="late" class="card">Join now</div>');
  });
  assert.deepEqual(await hidden(), ['help', 'late']);
  await activate();
  assert.equal(await page.evaluate(() => window.clicks), 2);
  await page.evaluate(() => window.matcher.disconnect());
}

const browser = await chromium.launch({executablePath: process.env.CHROMIUM_EXECUTABLE});
try {
  for (const touch of [false, true]) {
    const page = await browser.newPage(touch
      ? {viewport: {width: 390, height: 844}, isMobile: true, hasTouch: true, deviceScaleFactor: 3}
      : {viewport: {width: 1366, height: 768}});
    await page.route('**/*', route => route.abort());
    page.setDefaultTimeout(3000);
    await probe(page, touch);
    console.log(touch ? 'touch' : 'desktop', 'probes passed, median ms per 100 batches of 10 edits');
    for (const size of [100, 1000]) console.log(await page.evaluate(benchmark, size));
    await page.close();
  }
} finally {
  await browser.close();
}
