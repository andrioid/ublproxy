import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

// POR-02, POR-03, POR-05, ADM-02, ADM-04, RULE-01, RULE-02: local fixtures only, real page handlers.
function page(name, fetch, admin = false) {
  const elements = new Map(), messages = [];
  const element = () => ({ scrollIntoView() { this.scrolled = true; }, focus() { this.focused = true; }, value: '', textContent: '', children: [], style: {}, dataset: {},
    appendChild(child) { this.children.push(child); }, insertBefore(child,before) { this.children.splice(this.children.indexOf(before),0,child); }, setAttribute(k,v) { this[k] = v; },
    addEventListener(k,fn) { this[k] = fn; } });
  const html = readFileSync(new URL(`./${name}.gohtml`, import.meta.url), 'utf8');
  const suggestions = Array.from(html.matchAll(/<button disabled [^>]*data-url="([^"]+)" data-name="([^"]+)"/g),
    ([,url,name]) => ({...element(), disabled:true, dataset:{url,name}, nextElementSibling:element()}));
  const document = { createElement: element, querySelectorAll: selector => selector === '.suggest-link' ? suggestions : [],
    getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); } };
  let ready;
  const U = { authHeaders: () => ({}), isAdmin: () => admin, currentUser: () => "current-admin", ruleEffect: () => 'Block matching requests.', setTechnicalText: (el,text) => el.textContent=text,
    show: el => el.hidden = false, hide: el => el.hidden = true,
    showMsg(el,text,type) { el.textContent = text; messages.push({text,type}); }, clearMsg(el) { el.textContent = ""; },
    authGate(fn) { ready = fn; }, createToggle: (checked, change) => ({...element(), checked, change}),
    apiPatch: (path, body) => fetch(path, {method:'PATCH', body:JSON.stringify(body)}) };
  runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], {
    document, URL, window: { ublproxy: U, location: {hash:'#tracking-links'}, addEventListener() {} }, fetch, setInterval() {}, clearInterval() {}
  });
  return { elements, messages, ready, suggestions };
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

test('Rules offers recovery help and never loads a cleanup preference', async () => {
  const calls = [];
  const p = page('rules', async path => {
    calls.push(path);
    return {ok:true,json:async()=>path === '/api/rules' ? [] : {host:''}};
  });
  await p.ready();
  assert.deepEqual(calls.sort(), ['/api/rules','/api/rules/recovery']);
  const html = readFileSync(new URL('./rules.gohtml', import.meta.url), 'utf8');
  assert.match(html, /Missing a video or map/);
  assert.doesNotMatch(html, /cleanup-toggle/);
});

test('RULE-02 suggestions require a choice and respect paused custom subscriptions', async () => {
  const saved = [], writes = [];
  const p = page('subscriptions', async (path, opts) => {
    assert.equal(path, '/api/subscriptions');
    if (opts.method === 'POST') {
      const entry = JSON.parse(opts.body);
      writes.push(entry);
      saved.push({...entry, id:2, enabled:true});
    }
    return {ok:true,json:async()=>saved};
  });
  const chat = p.suggestions.find(s => s.dataset.url.endsWith('/easylist-chat.txt'));
  const cleanup = p.suggestions.find(s => s.dataset.url.endsWith('/LegitimateURLShortener.txt'));
  assert.ok(chat && cleanup);
  assert.ok(p.suggestions.every(s => s.disabled));
  saved.push({id:1,name:'Support',url:chat.dataset.url,enabled:false});
  await p.ready();
  assert.equal(p.elements.get('tracking-links')?.scrolled, true);
  assert.deepEqual(writes, []);
  assert.equal(chat.disabled, true);
  assert.match(chat.textContent, /paused/i);
  assert.equal(cleanup.disabled, false);
  const input = p.elements.get('sub-url');
  input.value = 'https://example.test/unfinished';
  await cleanup.click({preventDefault() {}});
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(writes, [{url:cleanup.dataset.url,name:cleanup.dataset.name}]);
  assert.equal(cleanup.disabled, true);
  assert.equal(input.value, 'https://example.test/unfinished');
  assert.match(cleanup.nextElementSibling.textContent, /added/i);
  saved.pop();
  await p.ready();
  assert.equal(cleanup.disabled, false);
  assert.equal(cleanup.nextElementSibling.textContent, '');
});

test('site recovery previews and sends only the hostname, then undoes the same pause', async () => {
  const calls = [];
  let available = false;
  const p = page('rules', async (path, opts) => {
    if (path !== '/api/rules/recovery') return {ok:true, json:async()=>[]};
    calls.push([opts.method,opts.body]);
    return {ok:available, json:async()=>opts.method === 'POST'
      ? {host:'www.read.test',id:'pause',seconds:600} : {host:'',id:'',seconds:0}};
  });
  const el = key => p.elements.get('r-'+key);
  await p.ready();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(el('retry').hidden, false);
  available = true;
  await el('retry').click();
  for (const bad of ['/john.smith/profile?secret=1','https:///john.smith/private','//john.smith/private','*.read.test','ftp://read.test','https://user:pass@read.test','127.0.0.1','read..test']) {
    el('host').value = bad;
    el('host').input();
    assert.equal(el('start').disabled, true);
  }
  el('host').value = 'https://WWW.Read.test:8443/path?private=1#fragment';
  el('host').input();
  assert.match(el('preview').textContent, /www\.read\.test/);
  await el('form').submit({preventDefault() {}});
  assert.equal(el('host').value, '');
  assert.equal(el('undo').focused, true);
  assert.match(el('msg').textContent,/dismiss/i);
  await el('undo').click();
  assert.equal(el('host').focused, true);
  assert.deepEqual(calls, [
    ['GET',undefined],['GET',undefined],
    ['POST','{"host":"www.read.test"}'],
    ['DELETE','{"host":"www.read.test","id":"pause"}']
  ]);
});

test('failed recovery changes focus the visible status check', async () => {
  for (const active of [false, true]) {
    const p = page('rules', async (path, opts) => {
      if (path !== '/api/rules/recovery') return {ok:true, json:async()=>[]};
      if (opts.method !== 'GET') throw Error('offline');
      return {ok:true, json:async()=>active ? {host:'read.test', id:'id', seconds:30} : {host:''}};
    });
    const el = key => p.elements.get('r-'+key);
    await p.ready();
    await new Promise(resolve=>setImmediate(resolve));
    if (active) await el('undo').click();
    else {
      el('host').value = 'read.test';
      await el('form').submit({preventDefault() {}});
    }
    assert.equal(el('retry').hidden, false);
    assert.equal(el('retry').focused, true);
  }
});
