import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// POR-03, POR-04, POR-06, RULE-01, RULE-02, SEC-04: exercise the shipped helpers, including failures.
function portal(fetch) {
  const elements = new Map();
  function element() { return { textContent: '', classList: { add() {}, remove() {} }, setAttribute() {}, appendChild() {}, addEventListener() {} }; }
  const document = { querySelectorAll: () => [], createElement: tag => ({...element(),tagName:tag}), createTextNode: text => ({textContent:text}),
    getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); } };
  const tokens = new Map([['ublproxy_token', 'saved-token']]);
  const window = {};
  runInNewContext(readFileSync(new URL('./shared.js', import.meta.url), 'utf8'), {
    window, document, fetch, location: { pathname: '/' },
    localStorage: { getItem: k => tokens.get(k), removeItem: k => tokens.delete(k) }
  });
  return { U: window.ublproxy, tokens, elements };
}
for (const failure of ['http', 'connection']) {
  test(`PATCH propagates ${failure} failure instead of claiming saved`, async () => {
    const { U } = portal(async () => { if (failure === 'connection') throw Error('offline'); return { ok: false, status: 500 }; });
    await assert.rejects(U.apiPatch('/api/rules/1', { enabled: false }));
  });
  test(`session ${failure} failure preserves token and hides protected content`, async () => {
    const { U, tokens, elements } = portal(async () => { if (failure === 'connection') throw Error('offline'); return { ok: false, status: 503 }; });
    let authenticated = false, unauthenticated = false;
    await U.checkSession(() => authenticated = true, () => unauthenticated = true);
    assert.equal(tokens.get('ublproxy_token'), 'saved-token');
    assert.equal(authenticated, false);
    assert.equal(unauthenticated, false);
    assert.match(elements.get('nav-status').textContent, /unavailable/i);
  });
}
test('invalid session requires sign-in', async () => {
  const { U, tokens } = portal(async () => ({ ok: false, status: 401 }));
  let unauthenticated = false;
  await U.checkSession(() => assert.fail('protected content'), () => unauthenticated = true);
  assert.equal(tokens.has('ublproxy_token'), false);
  assert.equal(unauthenticated, true);
});

for (const failure of ['http', 'connection']) {
  test(`rule and subscription switches recover after ${failure} failure and allow retry`, async () => {
    let reject = true;
    const { U } = portal(async () => {
      if (reject && failure === 'connection') throw Error('offline');
      return { ok: !reject, status: reject ? 500 : 200 };
    });
    const input = { checked: true, disabled: false, setAttribute(k, v) { this[k] = v; }, addEventListener(k, fn) { this[k] = fn; } };
    // Replace only the DOM boundary; execute the actual shipped toggle handler.
    // The test portal's createElement can be supplied the checkbox it contains.
    const source = readFileSync(new URL('./shared.js', import.meta.url), 'utf8');
    const window = {};
    runInNewContext(source, { window, location: { pathname: '/' },
      document: { querySelectorAll: () => [], getElementById: () => null,
        createElement: () => ({ querySelector: () => input }) } });
    const message = {};
    window.ublproxy.createToggle(true, value => U.apiPatch('/api/rules/1', { enabled: value }), 'Rule ||example.test^', message);
    input.checked = false;
    const pending = input.change();
    assert.equal(input.disabled, true);
    await pending;
    assert.equal(input.checked, true);
    assert.equal(input.disabled, false);
    assert.match(message.textContent, /last confirmed state.*retry/i);
    assert.equal(input['aria-label'], 'Rule ||example.test^');
    reject = false;
    input.checked = false;
    await input.change();
    assert.match(message.textContent, /saved.*paused/i);
    assert.equal(input.checked, false);
  });
}

test('common rule explanations name the HTTPS inspection target without guessing complex syntax', () => {
  const { U } = portal(async () => ({}));
  assert.match(U.ruleEffect({rule:'@@||news.ycombinator.com^',domain:''}), /news.ycombinator.com.*subdomains.*HTTPS inspection/i);
  assert.match(U.ruleEffect({rule:'@@||example.test/path',domain:''}), /exception.*may.*inspection/i);
  assert.match(U.ruleEffect({rule:'||ads.test^',domain:'news.test'}), /news.test/);
});

test('technical wrapping preserves exact text and treats markup as plain text', () => {
  const { U } = portal(async()=>({}));
  const target={children:[],appendChild(node){this.children.push(node);}};
  const text='@@||a-long.example.test/path^$script,<img src=x>';
  U.setTechnicalText(target,text);
  assert.equal(target.children.map(n=>n.textContent).join(''),text);
  assert.ok(target.children.filter(n=>n.tagName==='wbr').length>=6);
  assert.equal(target.children.filter(n=>n.tagName==='img').length,0);
});
