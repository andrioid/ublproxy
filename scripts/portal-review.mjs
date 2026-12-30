// Local-only portal review: no proxy, passkeys, remote lists or browsing data.
// Usage: PLAYWRIGHT_MODULE=/absolute/path/to/playwright/index.mjs node scripts/portal-review.mjs
// POR-01, POR-02, POR-03, POR-05, POR-06, POR-07, ADM-02, ADM-04, RULE-01, RULE-02, ONB-01, SEC-04; evidence stays in tmp/.
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { reviewPortalPolish } from './portal-polish-checks.mjs';
import { reviewFollowup } from './portal-followup-checks.mjs';
import { reviewSetup } from './portal-setup-checks.mjs';
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const reviewDir=process.env.PORTAL_REVIEW_DIR || 'tmp/portal-review';
assert.ok(reviewDir.startsWith('tmp/') && !reviewDir.split('/').includes('..'),'evidence must stay in tmp/');
const followupOnly=process.argv.includes('--followup-only');
await mkdir(reviewDir, { recursive: true });
execFileSync(process.env.GO_BINARY || 'go',['run','scripts/render-portal-fixtures.go'],{stdio:'inherit'});
const fragments=await readFile('static/nav.gohtml','utf8');
const nav=fragments.match(/{{ define "nav" }}([\s\S]*?){{ end }}/)[1];
const sessionError=fragments.match(/{{ define "session-error" }}([\s\S]*?){{ end }}/)[1];
const routes = { '/': 'portal', '/rules': 'rules', '/subscriptions': 'subscriptions', '/activity': 'activity', '/users': 'users' };
const server = createServer(async (req, res) => {
  const file = req.url.startsWith('/setup') ? reviewDir+'/setup-'+(new URL(req.url,'http://fixture').searchParams.get('mode') || 'explicit')+'.html' : routes[req.url] ? `static/${routes[req.url]}.gohtml` : req.url === '/static/shared.css' ? 'static/shared.css' : req.url === '/static/shared.js' ? 'static/shared.js' : req.url === '/static/activity-editor.js' ? 'static/activity-editor.js' : null;
  if (req.url==='/qr.png') { res.setHeader('Content-Type','image/svg+xml');res.end('<svg xmlns="http://www.w3.org/2000/svg" width="160" height="160"><rect width="160" height="160" fill="white"/><text x="20" y="80">Local fixture</text></svg>');return;}
  if (!file) { res.writeHead(404).end(); return; }
  res.setHeader('Content-Type', file.endsWith('.css') ? 'text/css' : file.endsWith('.js') ? 'application/javascript' : 'text/html');
  res.end((await readFile(file, 'utf8')).replace('{{ template "nav" }}', nav).replace('{{ template "session-error" }}',sessionError));
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
let browser;
const results = [];
let minimumTextContrast = Infinity;
let focusContrast = null;
try {
  browser = await chromium.launch({headless:true, executablePath:process.env.CHROMIUM_EXECUTABLE});
  const page = await browser.newPage();
  let role = 'admin', empty = false, patchFailure = '', sessionFailure = 0, loadFailure = false, dense = false;
  let holdPatch = false, releasePatch;
  const rules = [
    {id:1,rule:'@@||news.ycombinator.com^',domain:'',enabled:true},
    {id:2,rule:'||a-very-long-advertising-hostname.example.test/a/very/long/path/with/a-filter-that-must-remain-readable$script,third-party',domain:'news.example.test',enabled:false},
    {id:3,rule:'news.example.test##.advertisement',domain:'',enabled:true}
  ];
  const subs = [{id:1,name:'EasyList',url:'https://easylist.to/easylist/easylist.txt',enabled:true}];
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname;
    if (path==='/api/setup/verify') return route.fulfill({json:{ok:true}});
    if (path === '/api/whoami') return route.fulfill({status:sessionFailure || 200,json:{is_admin:role==='admin',credential_id:'current-admin'}});
    if (route.request().method() === 'POST') return route.fulfill({status:500,json:{error:'Fixture save rejected'}});
    if (route.request().method() === 'PATCH') {
      if (holdPatch) await new Promise(resolve=>releasePatch=resolve);
      if (patchFailure === 'connection') return route.abort('failed');
      return route.fulfill({status:patchFailure ? 500 : 200,json:{}});
    }
    if (loadFailure) return route.fulfill({status:503,json:{error:'Fixture service unavailable'}});
    let data = path === '/api/rules' ? (empty?[]:rules) : path === '/api/subscriptions' ? (empty?[]:subs) : path === '/api/activity/stats' ? {blocked:42,passthrough:9} : path === '/api/users' ? (empty?[]:[{id:'current-admin',is_admin:true,created_at:'2026-01-01'},{id:'another-local-fixture-credential-which-is-long',is_admin:false,created_at:'2026-02-01'}]) : (empty?[]:[{timestamp:'2026-12-30T12:34:56Z',type:'blocked',url:'https://ads.example.test/very/long/path/to/advertising.js',rule:'||ads.example.test^$script',ip:'192.0.2.10'}]);
    if (dense && Array.isArray(data)) {
      const original=data;
      data=[...original,...Array.from({length:22},(_,i)=>path==='/api/rules'?{id:100+i,rule:`||advertising-${i}.example.test/tracking/path$script,third-party`,domain:'news.example.test',enabled:i%3!==0}:path==='/api/subscriptions'?{id:100+i,name:`Local fixture list ${i+1}`,url:`https://lists.example.test/privacy/list-${i+1}.txt`,enabled:i%3!==0}:path==='/api/users'?{id:`local-fixture-credential-${i+1}-with-a-long-identifier`,is_admin:i%4===0,created_at:'2026-03-01'}:{timestamp:'2026-12-30T12:34:56Z',type:['blocked','passthrough','element-hidden'][i%3],url:`https://ads-${i}.example.test/path/to/resource.js`,rule:'||ads.example.test^$script',ip:'192.0.2.10'})];
    }
    return route.fulfill({json:data});
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  await page.goto(origin);
  async function visit(path) {
    await page.mouse.move(0,0);
    await page.evaluate(r => r === 'guest' ? localStorage.removeItem('ublproxy_token') : localStorage.setItem('ublproxy_token','local-fixture-token'),role);
    await page.goto(origin+path);
    await page.locator(role==='guest'?'#unauth-view':'#auth-view').waitFor({state:'visible'});
    if (path==='/' && role!=='guest') await page.locator('#stats-msg').filter({hasText:'Loading'}).waitFor({state:'hidden'});
  }
  async function capture(name) {
    await page.evaluate(async()=>{
      await document.fonts.ready;
      await Promise.all(document.getAnimations().filter(a=>a instanceof CSSTransition).map(a=>a.finished.catch(()=>{})));
      await new Promise(requestAnimationFrame);
    });
    await page.screenshot({path:`${reviewDir}/${name}.png`,fullPage:true});
    const dimensions = await page.evaluate(() => ({width:innerWidth,scroll:document.documentElement.scrollWidth}));
    if (dimensions.width<=390 && name.includes('-rules-populated')) {
      const available=await page.locator('#rules-list .item').first().evaluate(el=>({row:el.clientWidth,text:el.querySelector('.item-text').clientWidth}));
      assert.ok(available.text>=available.row*.9, `${name}: rule text competes with controls ${JSON.stringify(available)}`);
    }
    assert.ok(dimensions.scroll <= dimensions.width, `${name}: horizontal overflow ${JSON.stringify(dimensions)}`);
    const cdp = await page.context().newCDPSession(page);
    const tree = await cdp.send('Accessibility.getFullAXTree');
    for (const node of tree.nodes.filter(n=>!n.ignored && ['link','button','checkbox','textbox'].includes(n.role?.value))) {
      assert.ok(node.name?.value?.trim(), `${name}: unnamed ${node.role.value}`);
    }
    await writeFile(`${reviewDir}/${name}-accessibility.json`,JSON.stringify(tree,null,2));
    await cdp.detach();
    const contrast = await page.evaluate(() => {
      function rgb(color) { return color.match(/[\d.]+/g).slice(0,3).map(Number); }
      function luminance(color) { return rgb(color).map(c=>{c/=255;return c<=.04045?c/12.92:((c+.055)/1.055)**2.4;}).reduce((a,c,i)=>a+c*[.2126,.7152,.0722][i],0); }
      function background(el) { for (;el;el=el.parentElement) {const c=getComputedStyle(el).backgroundColor;if(c!=='rgba(0, 0, 0, 0)'&&c!=='transparent')return c;}return 'rgb(8,8,12)'; }
      return [...document.querySelectorAll('body *')].filter(el=>el.checkVisibility() && [...el.childNodes].some(n=>n.nodeType===3&&n.textContent.trim())).map(el=>{
        const fg=getComputedStyle(el).color,bg=background(el),a=luminance(fg),b=luminance(bg);
        return {text:el.textContent.trim().slice(0,90),fg,bg,ratio:(Math.max(a,b)+.05)/(Math.min(a,b)+.05)};
      });
    });
    await writeFile(`${reviewDir}/${name}-contrast.json`,JSON.stringify(contrast,null,2));
    for (const item of contrast) minimumTextContrast=Math.min(minimumTextContrast,item.ratio);
    for (const item of contrast) assert.ok(item.ratio>=4.5, `${name}: text contrast ${JSON.stringify(item)}`);
    results.push({name,...dimensions});
  }
  if (!process.argv.includes('--polish-only') && !followupOnly) {
  for (const width of [1280,390,320]) {
    await page.setViewportSize({width,height:900});
    for (role of ['guest','user','admin']) {
      empty=false;
      await visit('/');
      if (role === 'user') assert.equal(await page.locator('a[href="/activity"]:visible').count(),0);
      await capture(`${width}-${role}-dashboard`);
      if (role === 'guest') continue;
      empty=true;
      await visit('/');
      await page.locator('#stat-rules').filter({hasText:'0'}).waitFor();
      await capture(`${width}-${role}-dashboard-empty-personal`);
      empty=false;
      for (const path of role==='admin'?['/rules','/subscriptions','/activity','/users']:['/rules','/subscriptions']) {
        for (empty of [false,true]) {
          await visit(path);
          await page.locator('#load-msg').filter({hasText:'Loading'}).waitFor({state:'hidden'});
          await capture(`${width}-${role}-${path.slice(1)}-${empty?'empty':'populated'}`);
        }
      }
    }
  }
  role='admin'; empty=false;
  for (const path of ['/rules','/subscriptions']) {
    for (patchFailure of ['http','connection']) {
      await visit(path);
      const toggle = page.getByRole('checkbox').first();
      await toggle.waitFor();
      assert.ok(await toggle.getAttribute('aria-label'));
      await toggle.click();
      await page.getByRole('status').filter({hasText:'could not be confirmed'}).waitFor();
      assert.equal(await toggle.isChecked(),true);
      await capture(`320-admin-${path.slice(1)}-failed-${patchFailure}`);
      patchFailure='';
      await toggle.uncheck();
      await page.getByRole('status').filter({hasText:'Saved.'}).waitFor();
      assert.equal(await toggle.isChecked(),false);
    }
  }
  for (const path of ['/rules','/subscriptions']) {
    await visit(path);
    holdPatch=true;
    await page.getByRole('checkbox').first().click();
    await page.getByRole('status').filter({hasText:'Saving…'}).waitFor();
    assert.equal(await page.getByRole('checkbox').first().isDisabled(),true);
    await capture(`320-admin-${path.slice(1)}-pending`);
    holdPatch=false;
    releasePatch();
    await page.getByRole('status').filter({hasText:'Saved.'}).waitFor();
    if (path==='/rules') await page.getByRole('textbox',{name:'Rule text',exact:true}).fill('@@||bank.example.test^');
    else await page.getByRole('textbox',{name:'Blocklist URL',exact:true}).fill('https://lists.example.test/local.txt');
    await page.getByRole('button',{name:'Add',exact:true}).click();
    await page.getByRole('status').filter({hasText:'Your input is preserved'}).waitFor();
    await capture(`320-admin-${path.slice(1)}-failed-add`);
    assert.ok(await page.locator(path==='/rules'?'#rule-input':'#sub-url').inputValue());
  }
  await visit('/subscriptions');
  assert.equal(await page.getByRole('button',{name:/already added/i}).count(),1);
  assert.equal(await page.getByRole('button',{name:/already added/i}).isDisabled(),true);
  await visit('/users');
  assert.equal(await page.getByRole('button',{name:/Revoke admin.*current-admin/}).count(),0);
  await page.getByRole('button',{name:/Make admin.*another-local/}).click();
  const confirmation=await page.getByRole('dialog').textContent();
  assert.match(confirmation,/another-local-fixture-credential-which-is-long/);
  assert.match(confirmation,/view network activity/);
  await page.getByRole('dialog').getByRole('button',{name:'Cancel',exact:true}).click();
  for (sessionFailure of [503,401]) {
    await page.reload();
    await page.locator(sessionFailure===503?'#session-error':'#unauth-view').waitFor({state:'visible'});
    assert.equal(await page.locator('#auth-view').isVisible(),false);
    assert.equal(await page.evaluate(()=>localStorage.getItem('ublproxy_token')),sessionFailure===503?'local-fixture-token':null);
    await capture(`320-session-${sessionFailure}`);
    if (sessionFailure===503) {
      sessionFailure=0;
      await page.getByRole('button',{name:'Retry session check'}).click();
      await page.locator('#auth-view').waitFor({state:'visible'});
      sessionFailure=503;
    }
  }
  sessionFailure=0;
  await visit('/activity');
  loadFailure=true;
  await page.getByRole('status').filter({hasText:'stale'}).waitFor({timeout:10000});
  await capture('320-admin-activity-stale');
  loadFailure=false;
  await page.getByRole('button',{name:'Retry loading'}).click();
  await page.getByRole('status').filter({hasText:'Updated'}).waitFor();
  await visit('/rules');
  await page.getByRole('button',{name:'Menu',exact:true}).click();
  const reached=[];
  for (let i=0;i<30;i++) {
    await page.keyboard.press('Tab');
    const active=await page.evaluate(()=>({tag:document.activeElement.tagName,text:document.activeElement.textContent.trim(),id:document.activeElement.id,type:document.activeElement.type}));
    reached.push(active);
    if (active.type==='checkbox') break;
  }
  assert.ok(reached.some(el=>el.id==='nav-logout'));
  assert.ok(reached.some(el=>el.text==='Users'));
  assert.equal(reached.at(-1).type,'checkbox');
  await writeFile(reviewDir+'/keyboard.json',JSON.stringify(reached,null,2));
  await page.keyboard.press('Escape');
  await page.getByRole('checkbox').first().focus();
  await capture('320-admin-rules-keyboard-focus');
  const focus = await page.getByRole('checkbox').first().evaluate(el=>{
    const style=getComputedStyle(el.nextElementSibling);
    function luminance(color) { return color.match(/[\d.]+/g).slice(0,3).map(Number).map(c=>{c/=255;return c<=.04045?c/12.92:((c+.055)/1.055)**2.4;}).reduce((a,c,i)=>a+c*[.2126,.7152,.0722][i],0); }
    const background=getComputedStyle(el.closest('.card')).backgroundColor;
    const a=luminance(style.outlineColor),b=luminance(background);
    return {visible:el.matches(':focus-visible'),outline:style.outlineColor,width:style.outlineWidth,background,contrast:(Math.max(a,b)+.05)/(Math.min(a,b)+.05)};
  });
  assert.equal(focus.visible,true);
  assert.equal(focus.width,'3px');
  assert.ok(focus.contrast>=3);
  await page.keyboard.press('Space');
  await page.getByRole('status').filter({hasText:'Saved.'}).waitFor();
  assert.equal(await page.getByRole('checkbox').first().isChecked(),false);
  await writeFile(reviewDir+'/focus.json',JSON.stringify(focus,null,2));
  assert.ok(await page.getByRole('textbox',{name:'Rule text',exact:true}).count());
  assert.ok(await page.getByRole('textbox',{name:'Site restriction (optional)',exact:true}).count());
  focusContrast=focus.contrast;
  }
  const reviewState={page,visit,capture,setState(state) {
    if ('role' in state) role=state.role;
    if ('empty' in state) empty=state.empty;
    if ('dense' in state) dense=state.dense;
    if ('sessionFailure' in state) sessionFailure=state.sessionFailure;
    if ('patchFailure' in state) patchFailure=state.patchFailure;
  }};
  if (!followupOnly) await reviewPortalPolish(reviewState);
  await reviewFollowup(reviewState);
  if (!process.argv.includes('--polish-only') && !followupOnly) await reviewSetup({page,capture});
  await writeFile(reviewDir+'/matrix.json',JSON.stringify(results,null,2));
  await writeFile(reviewDir+'/summary.json',JSON.stringify({views:results.length,browser:browser.version(),node:process.version,minimumTextContrast,focusContrast,focusContrastMeasured:focusContrast!==null},null,2));
  console.log(`Verified ${results.length} views with screenshots and Chromium accessibility trees.`);
} finally { await browser?.close(); await new Promise(resolve=>server.close(resolve)); }
