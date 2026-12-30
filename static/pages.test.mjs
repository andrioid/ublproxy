import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// POR-02, POR-03, POR-05, ADM-02, ADM-04, RULE-01, RULE-02: local fixtures only, real page handlers.
function page(name, fetch, admin = false) {
  const elements = new Map(), messages = [];
  const element = () => ({ value: '', textContent: '', children: [], style: {}, dataset: {},
    appendChild(child) { this.children.push(child); }, insertBefore(child,before) { this.children.splice(this.children.indexOf(before),0,child); }, setAttribute(k,v) { this[k] = v; },
    addEventListener(k,fn) { this[k] = fn; } });
  const document = { createElement: element, querySelectorAll: () => [],
    getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); } };
  let ready;
  const U = { authHeaders: () => ({}), isAdmin: () => admin, currentUser: () => "current-admin", ruleEffect: () => 'Block matching requests.', setTechnicalText: (el,text) => el.textContent=text,
    show: el => el.hidden = false, hide: el => el.hidden = true,
    showMsg(el,text,type) { el.textContent = text; messages.push({text,type}); }, clearMsg() {},
    authGate(fn) { ready = fn; }, createToggle: (checked, change) => ({...element(), checked, change}),
    apiPatch: (path, body) => fetch(path, {method:'PATCH', body:JSON.stringify(body)}) };
  runInNewContext(readFileSync(new URL(`./${name}.gohtml`, import.meta.url), 'utf8').match(/<script>([\s\S]*?)<\/script>/)[1], {
    document, window: { ublproxy: U }, fetch, setInterval() {}, clearInterval() {}
  });
  return { elements, messages, ready };
}
for (const name of ['rules', 'subscriptions', 'activity', 'users']) {
  for (const failure of ['http', 'connection']) {
    test(`${name} distinguishes ${failure} load failure from empty data`, async () => {
      const p = page(name, async () => { if (failure === 'connection') throw Error('offline'); return {ok:false,status:500}; });
      await p.ready();
      await new Promise(resolve => setImmediate(resolve));
      assert.ok(p.messages.some(m => m.type === 'error' && /load|refresh/i.test(m.text)));
    });
  }
}
test('dashboard activity action is restricted to admins', () => {
  const source = readFileSync(new URL('./portal.gohtml', import.meta.url), 'utf8');
  assert.match(source, /<a[^>]*data-admin[^>]*href="\/activity"|<a[^>]*href="\/activity"[^>]*data-admin/);
});

test('current admin is identified and cannot revoke their own role', async () => {
  const p = page('users', async () => ({ok:true,json:async()=>[{id:'current-admin',is_admin:true,created_at:'2026-01-01'}]}), true);
  // The shared session exposes the full current credential, never a truncated match.
  // Set through the fixture boundary when bootstrapping the page.
  await p.ready();
  await new Promise(resolve => setImmediate(resolve));
  const row = p.elements.get('users-list').children[0];
  assert.ok(row.children.some(c => c.children.some(child=>child.textContent==='Admin · you')));
  assert.equal(row.children.some(c => c.textContent === 'Revoke admin'), false);
});
for (const name of ['rules','subscriptions']) {
  for (const failure of ['http','connection']) {
    test(`${name} delete ${failure} failure is visible and keeps saved entries`, async () => {
      let deleted = false;
      const p = page(name, async (path,opts) => {
        if (opts?.method === 'DELETE') {
          deleted=true;
          if (failure==='connection') throw Error('offline');
          return {ok:false,status:500};
        }
        return {ok:true,json:async()=>name==='rules'?[{id:1,rule:'||example.test^',enabled:true}]:[{id:1,name:'Local list',url:'https://example.test/list',enabled:true}]};
      });
      await p.ready();
      await new Promise(resolve=>setImmediate(resolve));
      const row=p.elements.get(name==='rules'?'rules-list':'subs-list').children[0];
      await row.children.find(c=>c.className==='item-controls').children.at(-1).click();
      await new Promise(resolve=>setImmediate(resolve));
      assert.equal(deleted,true);
      assert.ok(p.messages.some(m=>m.type==='error' && /delete|remov/i.test(m.text)));
    });
  }
}

test('role-change controls name the full affected credential', async () => {
  const p = page('users', async () => ({ok:true,json:async()=>[{id:'other-account',is_admin:false,created_at:'2026-01-01'}]}), true);
  await p.ready();
  await new Promise(resolve=>setImmediate(resolve));
  const button=p.elements.get('users-list').children[0].children.at(-1);
  assert.match(button['aria-label'], /Make admin.*other-account/);
});
for (const name of ['rules','subscriptions']) {
  test(`${name} keeps save feedback beside the affected item`, async () => {
    const p = page(name, async () => ({ok:true,json:async()=>name==='rules'?[{id:1,rule:'||example.test^',enabled:true}]:[{id:1,name:'Local list',url:'https://example.test/list',enabled:true}]}));
    await p.ready();
    await new Promise(resolve=>setImmediate(resolve));
    const row=p.elements.get(name==='rules'?'rules-list':'subs-list').children[0];
    assert.equal(row.children.at(-1).role,'status');
    assert.equal(row.children.at(-2).className,'item-controls');
  });
}

for (const name of ['rules','subscriptions']) {
  test(`${name} preserves readable server validation details and input after a rejected add`,async()=>{
    const p=page(name,async()=>({ok:false,status:400,json:async()=>({error:'Unsupported fixture value'})}));
    const input=p.elements.get(name==='rules'?'rule-input':'sub-url');
    input.value=name==='rules'?'example.test##.bad':'https://example.test/invalid-list';
    const original=input.value;
    await p.elements.get(name==='rules'?'btn-add-rule':'btn-add-sub').click();
    await new Promise(resolve=>setImmediate(resolve));
    assert.ok(p.messages.some(m=>m.type==='error' && m.text.includes('Unsupported fixture value')));
    assert.equal(input.value,original);
  });
}

test('personal cleanup retries loading and saves only the preference', async () => {
  const calls = [];
  let available = false;
  const p = page('rules', async (path, opts) => {
    if (path === '/api/rules') return {ok:true,json:async()=>[]};
    calls.push([path, opts?.method || 'GET', opts?.body]);
    return {ok:available, json:async()=>({enabled:false})};
  });
  await p.ready();
  await new Promise(resolve=>setImmediate(resolve));
  const retry = p.elements.get('cleanup-retry');
  assert.equal(retry.hidden, false);
  available = true;
  await retry.click();
  const toggle = p.elements.get('cleanup-toggle').children[0];
  assert.equal(toggle.checked, false);
  await toggle.change(true);
  assert.equal(p.elements.get('cleanup-state').textContent, 'Enabled');
  assert.deepEqual(calls, [
    ['/api/rules/tracking-cleanup','GET',undefined],
    ['/api/rules/tracking-cleanup','GET',undefined],
    ['/api/rules/tracking-cleanup','PATCH','{"enabled":true}']
  ]);
});
