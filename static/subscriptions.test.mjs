import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// Exercise the real inline portal handler with fetch and the DOM boundary
// stubbed, without needing a browser or external dependencies (REL-02).
const source = readFileSync(new URL('./subscriptions.gohtml', import.meta.url), 'utf8')
  .match(/<script>([\s\S]*?)<\/script>/)[1];

async function refresh(body, ok = true) {
  const elements = new Map();
  const messages = [];
  const document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, {
        textContent: '', disabled: false,
        addEventListener(event, fn) { this[event] = fn; }
      });
      return elements.get(id);
    },
    querySelectorAll() { return []; }
  };
  runInNewContext(source, {
    document,
    window: { ublproxy: {
      clearMsg() {}, authHeaders() { return {}; }, authGate() {},
      showMsg(el, text, type) { messages.push({ text, type }); }
    } },
    fetch: async () => ({ ok, json: async () => body })
  });
  const button = elements.get('btn-refresh-subs');
  await button.click();
  assert.equal(button.disabled, false);
  assert.equal(button.textContent, 'Refresh All');
  return messages.at(-1);
}

test('partial refresh describes cached and missing copies per URL', async () => {
  const message = await refresh({status:'partial',refreshed:1,failed:2,superseded:0,results:[
    {url:'https://lists.test/ok',status:'refreshed',cachedFallback:false},
    {url:'https://lists.test/cached',status:'failed',error:'HTTP 503',cachedFallback:true},
    {url:'https://lists.test/missing',status:'failed',error:'HTTP 503',cachedFallback:false}
  ]});
  assert.equal(message.type, 'error');
  assert.match(message.text, /1.*refreshed/i);
  assert.match(message.text, /2.*failed/i);
  assert.match(message.text, /https:\/\/lists.test\/cached.*cached copy/i);
  assert.match(message.text, /https:\/\/lists.test\/missing.*no usable cached copy/i);
  assert.doesNotMatch(message.text, /all blocklists refreshed/i);
});

test('total failure preserves fallback details on non-2xx response', async () => {
  const message = await refresh({status:'failed',refreshed:0,failed:1,superseded:0,results:[
    {url:'https://lists.test/missing',status:'failed',error:'invalid list',cachedFallback:false}
  ]}, false);
  assert.equal(message.type, 'error');
  assert.match(message.text, /1.*failed/i);
  assert.match(message.text, /https:\/\/lists.test\/missing.*no usable cached copy/i);
});

test('empty refresh does not claim downloads succeeded', async () => {
  const message = await refresh({status:'ok',refreshed:0,failed:0,superseded:0,results:[]});
  assert.match(message.text, /no enabled subscriptions/i);
});

test('superseded refresh describes newer refresh instead of success', async () => {
  const message = await refresh({status:'superseded',refreshed:0,failed:0,superseded:1,results:[
    {url:'https://lists.test/list',status:'superseded',cachedFallback:false}
  ]});
  assert.equal(message.type, 'info');
  assert.match(message.text, /newer refresh/i);
  assert.doesNotMatch(message.text, /all blocklists refreshed/i);
});
